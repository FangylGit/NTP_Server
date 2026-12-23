# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】程序的"记账本"
# ======================================================================
# 谁来对过时、什么时候来的、对表偏差多少，都记在 logs 下的一个数据库
# 文件里。网页面板上的统计数字、趋势图、报表都从这儿来。
# 为什么不让每个功能自己直接写数据库：写盘很慢，而回答对时请求要快。
# 这里的做法是"先排队、后批量写"：各处只把一条记录塞进队列（_db_queue）
# 就马上返回，后台线程攒够一批再一次性写进数据库，速度差别很大。
# 大致流程：init_db 开机时把表和索引建好 → 各处调用 log_request 等入口
# 塞队列 → 后台 flush 线程成批写盘 → 定时删掉过期的旧记录。
# 停机时有个特殊记号 "__SHUTDOWN__"：后台线程看到它，会先把队列里剩的
# 记录全写完再退出，保证最后几笔不丢。
# 关键判断：队列塞满了会改成当场直接写，宁可慢一点也不丢记录。
# ======================================================================
"""存储与审计域（P3 拆分）：一切写库行为的唯一出口，并且**持有数据库连接本身**。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  · 数据库本体 —— init_db() 建表/建索引/设 PRAGMA，连接句柄 `_db` 与写锁 `_db_lock`
    就在这里（第 12 个也是最后一个域，随 init_db 一并归位）；
  · 后台 flush 线程 —— 请求日志攒批后单次 commit，把 100 次 fsync 压成 1 次，
    避免 NTP 主循环被磁盘 IO 阻塞导致 UDP 丢包（v1.2.7 起，高并发刚需）；
  · 偏移历史 —— 每次同步的偏差样本，面板趋势图的数据源；
  · 同步审计 —— 逐客户端的授时记录（带节流，防高频客户端刷表）；
  · 请求日志 —— NTP 请求的入队入口（ntp_udp 的调用点）；
  · 过期清理 —— 长期离线客户端与超期日志的定期删除。

■ 队列元素契约（改动即跨模块兼容性变更）
  ("NTP", (ts, client_ip, client_port, version, mode, offset))
  ("MB",  (ts, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception))
  ("ACL", (ts, client_ip))        —— 被 ACL 拒绝的请求，**不进 requests 表**（没被服务，
                                     计入会污染报表），只更新 clients 的 last_seen/denied_count
  ("__SHUTDOWN__",)               —— 退出哨兵，收完剩余数据即退出线程

■ 谁在往队列里写
  ntp_udp（NTP 请求与 ACL 拒绝）、modbus（Modbus 请求）以及本域自己。
  **写入方必须用 `storage.log_request` / `storage.log_modbus_request`**，
  不要直接碰 ns._db_queue —— 那里还有"队列满时降级同步写"的兜底逻辑。

■ 本域与其它域的关系
  · 读取主模块的 _db_queue / cfg / _running / get_offset / NTP_EPOCH，
    全部按 `ns.xxx` 属性访问（原因见 alarm.py 文件头：cfg 会被整体替换）。
  · 被 ntp_udp 与 modbus 调用（写请求日志），被主模块的 HTTP 路由调用（查历史/审计）。

与主模块的约定（详见 alarm.py 文件头的完整说明）
--------------------------------------------------------------
1) 本域状态（_db / _db_lock / _ntp_requests_total / _DB_FLUSH_* / _prune_interval /
   _last_prune / _db_flush_thread / _AUDIT_THROTTLE_S / _audit_last）在本文件内是普通
   模块级全局；**域外一律以 `storage.xxx` 访问** —— 写在主模块里就是第二个副本：
   /metrics 读主模块那份、本域写自己那份，计数器**永远不动且零报错**。
2) 仍留在主模块的东西（_db_queue / cfg / _running / get_offset / NTP_EPOCH）
   一律按属性写 `ns.xxx`。
   注：_db_queue 与 _DB_QUEUE_MAX 刻意留在主模块 —— 它是多域共享的写入通道，
   搬走会让 ntp_udp / modbus 的写库链路断掉。

⚠ 本模块内部**不要写 `ns._db` / `ns._db_lock`**（连接已归本域所有，主模块那份不存在）。
  归位时这里踩过一次真的：init_db 把连接建在 `storage._db`，而函数体里仍写着
  `ns._db.execute(...)` —— 那份是 None，抛 AttributeError 又被写库函数的
  `except Exception: logging.debug(...)` 静默吞掉，结果是"审计表一直是空的"、
  零报错。守门测试 test_db_connection_is_owned_by_storage_and_really_writable
  用真写 + 真读把这整条链路锁住了。
3) 本模块顶部 `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
   **不得在导入期访问 ns 的任何属性**。
"""
import contextlib  # _db_conn 的上下文管理器
import logging
import queue  # 队列满时捕获 queue.Full
import shutil  # 数据库恢复时的文件回退路径（写连接尚未建立时）
import sqlite3  # 类型标注与异常捕获
import struct  # 同步审计里解析 NTP 报文头
import threading  # flush 线程
import time  # 时间戳与节流窗口
import util_time  # M9：时间格式化单一真源（fmt_dt/fmt_stamp 等，替代散落 strftime）
from datetime import datetime  # 告警事件查询把时间戳转成可读文本（面板与 CSV 共用）

import alarm  # 关键基础设施故障告警（写库失败、队列积压）
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）

# ---- 请求计数（Prometheus /metrics 指标）----
_ntp_requests_total = 0     # NTP 请求累计计数

# ---- SQLite 批量写入的攒批参数（v1.2.7 新增：队列 + 后台线程攒批 commit 降 fsync 次数）----
_DB_FLUSH_BATCH = 100        # 单次 flush 达到此条数就提交事务（攒批大小）
# DB flush 线程的批量攒批时间窗口（秒，默认 1.0s）
_DB_FLUSH_INTERVAL = 1.0     # 最长 flush 间隔（秒）：即使不满 BATCH，超过 1 秒也会 flush
# 数据库清理（删除超期日志）的间隔（秒）
_prune_interval = 30.0       # 旧记录清理周期（秒）：后台 flush 线程顺便做一次
# 上次执行 DB 清理的时间戳
_last_prune = 0.0            # 上次执行 prune 的时间戳（单调时钟）

# 后台 DB flush 线程句柄（start_db_flush_thread() 启动，daemon）
_db_flush_thread = None      # 后台 flush 线程句柄（main() 启动，daemon 线程随主进程退出）
# ---- 客户端同步审计 ----
_AUDIT_THROTTLE_S = 60.0    # 每客户端审计记录最小间隔（秒），防止高频客户端刷表
_audit_last = {}            # {client_ip: 上次审计记录时间戳}，节流用


# SQLite 写锁（WAL 模式下写操作需要串行化）
_db_lock = threading.Lock()     # 数据库写入锁

# SQLite 写入专用连接（单连接 + 锁，避免多线程并发问题）；由 init_db() 创建
_db = None


def _db_flush_loop():
    """后台 flush 线程主循环：从队列攒批 → executemany → 单次 commit。

    为什么要单独一个线程：
      NTP 每收到一个请求（几百 pps 很常见）都直接 INSERT + commit，每次 commit 都会触发
      fsync 落盘。SQLite 默认 DELETE 模式下 fsync 是同步的，高并发下磁盘 IO 被打满，
      主线程（ntp_udp.ntp_server_loop）在 log_request 里被阻塞 → UDP 包在 socket 缓冲区溢出 → 丢包。
      改成队列 + 后台线程后：
        - 写库线程一次性处理 100 条再 commit（1 次 fsync 代替 100 次）
        - 主线程只做 queue.put（微秒级），不会被磁盘 IO 卡住
        - WAL 模式下读线程（Web 面板查询）不受写影响

    队列里的元素类型约定（都是元组，首元素是类型标签）：
        ("NTP", (ts, client_ip, client_port, version, mode, offset))
        ("MB",  (ts, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception))
        ("ACL", (ts, client_ip))
            —— 被设备访问控制拒绝的请求（v1.2.12）。**不进 requests 表**：
               它没有被服务，计入"已服务请求数"会污染报表统计；
               只更新 clients 表的 last_seen 与 denied_count，供面板显示"在线但被拒"。
    退出哨兵：("__SHUTDOWN__",) —— 收到后处理完队列里剩余数据就退出线程。
    """
    global _last_prune  # 允许修改上次 prune 时间戳
    # 先做一次队列 drain + 批量 INSERT。queue.Queue 有 queue.Empty 异常，
    # 用非阻塞 get_nowait + 循环，攒够 BATCH 就 commit；拿不到就等一小段时间。
    batch = []  # 当前攒的批次，元素是队列里的原始 tuple
    batch.append(None)  # 先塞个占位，下面循环直接 overwrite；实际第一次会被覆盖
    # 进程启动时可能还没请求进来就进入 flush 循环，用 maxsize + 初始 timeout 避免空转
    while ns._running:
        try:
            # 非阻塞取一条，拿不到就等 _DB_FLUSH_INTERVAL 秒；攒批满了也立即 flush
            item = ns._db_queue.get(timeout=_DB_FLUSH_INTERVAL)  # 这里会阻塞到超时或有数据
        except queue.Empty:  # 预期：队列超时无数据（非错误，正常退出条件）
            # 超时：不管攒了多少条都 flush 一次（最多攒了 0 条也没关系）
            if len(batch) > 1:  # 除了占位符之外有真数据才 flush
                _db_commit_batch(batch[1:])  # 跳过占位符
                batch = [None]  # 重置批次
            # 顺便做旧记录清理（每 prune_interval 秒扫一次）
            _maybe_prune()
            continue
        # 收到退出哨兵，处理完当前批次里剩余的数据就退出
        if isinstance(item, tuple) and len(item) == 1 and item[0] == "__SHUTDOWN__":
            if len(batch) > 1:  # 占位符 + 真数据
                _db_commit_batch(batch[1:])  # 退出前把最后一批落盘，不丢
            break  # 线程退出
        # 正常数据：追加到批次
        batch.append(item)
        # 攒够 BATCH 立即 commit，不等 timeout
        if len(batch) - 1 >= _DB_FLUSH_BATCH:
            _db_commit_batch(batch[1:])  # 跳过占位符
            batch = [None]  # 重置批次


def _db_commit_batch(items: list):
    """把攒好的一批数据一次性写入数据库并 commit。

    为什么用 executemany：
      executemany 比循环里单次 execute 快 5~10 倍（SQLite 内部只解析一次 SQL 模板，
      后面只传参数）。再加上 WAL + NORMAL 模式下一次 commit 只触发一次 fsync，
      攒 100 条相当于把 fsync 频率从"每条一次"降到"每 100 条一次"。

    clients 表用 INSERT OR IGNORE + 单独 UPDATE 两步代替原来的 ON CONFLICT DO UPDATE：
      executemany 不支持 UPSERT 里的复杂 CASE WHEN 表达式，拆开写更稳。
      先 INSERT OR IGNORE（插入新客户端），再 UPDATE（更新 last_seen / request_count）。
      UPDATE 里用 CASE WHEN prev_seen = last_seen THEN excluded.last_seen ELSE clients.last_seen END
      是为了记录"倒数第二次请求时间"（prev_seen），供面板观察请求间隔。
    """
    if not items:  # 空批次直接返回，避免 commit 空事务
        return  # 提前返回
    # 按类型分组：NTP 请求和 Modbus 请求不同表
    ntp_rows = []  # ("NTP", ...) 取出的参数元组列表
    mb_rows = []   # ("MB", ...) 取出的参数元组列表
    acl_rows = []  # ("ACL", ...) 被访问控制拒绝的请求：(ts, ip)；不计入 request_count
    # 客户端 IP 映射：{ip: (last_seen_ts, request_count_delta)} —— 合并同一 IP 的多次请求
    # 这样如果同一客户端在一批里发了 50 个 NTP 包，只做 1 次 UPSERT
    client_updates: dict[str, tuple[float, int]] = {}  # {ip: (last_seen_ts, count_delta)}
    for item in items:  # 遍历批次每个条目
        if item[0] == "NTP":  # NTP 请求类型
            params = item[1]  # (ts, ip, port, version, mode, offset)
            ntp_rows.append(params)  # 追加到 NTP 批量列表
            # clients 表更新：合并同一 IP 的多条
            ip = params[1]  # client_ip 在元组第 2 位
            ts = params[0]  # 请求时间戳在第 1 位
            # 同批次内同一 IP 取"最新时间戳 + 请求数累加"
            if ip in client_updates:  # 已在批次里见过
                prev_ts, prev_cnt = client_updates[ip]
                client_updates[ip] = (max(prev_ts, ts), prev_cnt + 1)
            else:  # 第一次见这个 IP
                client_updates[ip] = (ts, 1)  # request_count +1
        elif item[0] == "MB":  # Modbus 请求类型
            params = item[1]  # (ts, ip, port, unit_id, func_code, start_addr, quantity, exception)
            mb_rows.append(params)  # 追加到 Modbus 批量列表
            # Modbus 也更新 clients 表（面板网络结构要展示所有客户端）
            ip = params[1]  # client_ip 在元组第 2 位
            ts = params[0]  # 请求时间戳在第 1 位
            if ip in client_updates:
                prev_ts, prev_cnt = client_updates[ip]
                client_updates[ip] = (max(prev_ts, ts), prev_cnt + 1)
            else:
                client_updates[ip] = (ts, 1)
        elif item[0] == "ACL":  # 被设备访问控制拒绝的请求（v1.2.12）
            # 与上面两类分开处理：这类请求**没有被服务**，只更新 last_seen 与 denied_count。
            # 若把它也算进 request_count，面板的"请求次数"与报表就会把被拒请求混进来，
            # 运维将无法分辨"设备在正常取时间"还是"设备一直被挡在门外"。
            acl_rows.append(item[1])  # (ts, ip)
    # 真正写入：加锁保护 SQLite 连接（_db 是全局单连接，多线程下必须串行）
    failure = None  # 本批是否写失败；告警留到锁外再发，避免与"告警落库"抢同一把锁
    with _db_lock:  # 使用 _db_lock 保证同一时间只有一个线程操作 _db
        try:  # 开启异常捕获，数据库错误不应中断 flush 线程
            # ---- NTP 请求表 ----
            if ntp_rows:  # 批次里有 NTP 请求才写
                _db.executemany(  # executemany 批量 INSERT，比单次 execute 快 5-10 倍
                    "INSERT INTO requests (ts, client_ip, client_port, version, mode, offset) VALUES (?,?,?,?,?,?)",
                    ntp_rows,  # 第二个参数是列表，每个元素是一条参数元组
                )
            # ---- Modbus 请求表 ----
            if mb_rows:  # 批次里有 Modbus 请求才写
                _db.executemany(
                    "INSERT INTO modbus_requests (ts, client_ip, client_port, unit_id, func_code, start_addr, quantity, exception) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    mb_rows,  # Modbus 8 个字段
                )
            # ---- clients 表 ----
            if client_updates:  # 有客户端需要更新才处理
                # 第一步：INSERT OR IGNORE（新客户端首次出现）
                # executemany 批量插入，冲突（IP 已存在）时自动忽略
                insert_params = [  # 构建 INSERT 参数列表
                    (ip, ts, ts, ts)  # (ip, first_seen, last_seen, prev_seen) —— 首次出现时三个时间戳一样
                    for ip, (ts, _cnt) in client_updates.items()
                ]
                _db.executemany(
                    "INSERT OR IGNORE INTO clients (ip, first_seen, last_seen, prev_seen, request_count) VALUES (?, ?, ?, ?, 0)",
                    insert_params,  # INSERT OR IGNORE 避免 UNIQUE 冲突报错
                )
                # 第二步：UPDATE（已存在客户端的 last_seen / request_count / prev_seen）
                # 原来的单条 SQL 用 ON CONFLICT DO UPDATE + CASE WHEN，批量时拆开写更简单
                # 这里用 CASE WHEN 记录 prev_seen：只有当 clients.last_seen != 即将设为的 last_seen
                # 时才更新 prev_seen = clients.last_seen（记录上一次的时间戳）
                update_params = [  # 构建 UPDATE 参数列表
                    (ts, cnt, ip)  # (last_seen 新值, request_count 增量, WHERE 条件 ip)
                    for ip, (ts, cnt) in client_updates.items()
                ]
                _db.executemany(
                    "UPDATE clients SET "
                    "  last_seen = ?, "
                    "  request_count = request_count + ?, "
                    "  prev_seen = CASE WHEN last_seen IS NOT NULL AND last_seen != ? THEN last_seen ELSE prev_seen END "
                    "WHERE ip = ?",
                    # executemany 参数是 list of tuple，这里每个 tuple 有 3 个参数（多出来的一个 prev_seen
                    # 赋值逻辑里的参数也要传入）—— 让我数一下：
                    # last_seen = ?                    → 第 1 个 ?
                    # request_count = request_count + ? → 第 2 个 ?
                    # CASE WHEN ... last_seen != ?    → 第 3 个 ? （和 last_seen 同一个值）
                    # WHERE ip = ?                     → 第 4 个 ?
                    # 重新构建参数：(last_seen, cnt, last_seen, ip) 四个值
                    [(ts, cnt, ts, ip) for ip, (ts, cnt) in client_updates.items()],
                )
            # ---- 被访问控制拒绝的请求（v1.2.12）----
            if acl_rows:  # 有被拒请求才写
                # 设备可能从未被本机服务过（白名单模式下首次出现即被拒），故同样先 INSERT OR IGNORE
                _db.executemany(
                    "INSERT OR IGNORE INTO clients (ip, first_seen, last_seen, prev_seen, request_count) "
                    "VALUES (?, ?, ?, ?, 0)",
                    [(r_ip, r_ts, r_ts, r_ts) for r_ts, r_ip in acl_rows],
                )
                # request_count 不加：被拒的请求不算"已服务"；只累加 denied_count
                _db.executemany(
                    "UPDATE clients SET "
                    "  last_seen = ?, "
                    "  denied_count = COALESCE(denied_count, 0) + 1, "
                    "  prev_seen = CASE WHEN last_seen IS NOT NULL AND last_seen != ? THEN last_seen ELSE prev_seen END "
                    "WHERE ip = ?",
                    [(r_ts, r_ts, r_ip) for r_ts, r_ip in acl_rows],
                )
            # ---- 一次 commit：把上面所有写库操作一次性提交 ----
            # WAL + NORMAL 模式下这次 commit 会触发 checkpoint（WAL 里的页写回主库），
            # 但 checkpoint 是后台做的，不阻塞后续请求。
            _db.commit()  # 提交事务，完成本次批量写入
        except sqlite3.OperationalError as e:  # 预期：数据库忙/锁/表不存在
            # SQLite 操作错误（数据库锁死、磁盘满等）：记录日志但不退出 flush 线程
            # 异常抛出去会让 daemon 线程直接挂掉，后续所有写库都失败
            logging.warning("批量写库失败（OperationalError）：%s，当前批次 %d 条丢失", e, len(items))
            failure = "SQLite 操作失败：%s，本批 %d 条记录丢失" % (e, len(items))
        except Exception as e:
            # 其他异常（磁盘满、权限等）：同样只记录日志，不杀线程
            logging.error("批量写库失败：%s，当前批次 %d 条丢失", e, len(items))
            failure = "写库异常：%s，本批 %d 条记录丢失" % (e, len(items))
    # 告警必须放在 _db_lock 外面：trigger_alarm() 会把告警事件写进同一个库，
    # 那一步也要拿这把锁，在锁里调用就会自己等自己（死锁）。
    if failure:
        alarm.infra_failure("数据库写库", failure)
    else:
        alarm.infra_recovered("数据库写库", "批量写入已恢复正常")
        alarm.infra_recovered("写库队列积压", "后台写入已跟上")


def _maybe_prune():
    """后台 flush 线程顺便检查旧记录清理。

    原来 prune_clients() / prune_old_logs() 是在 log_request() 里每次都调用，
    导致每个 NTP 请求都做 SELECT COUNT(*) + DELETE 两次 SQL。
    现在改成：flush 线程每 prune_interval（默认 30 秒）扫一次，
    把高频的"每次请求都扫"降到低频的"定时扫"。
    """
    global _last_prune  # 允许修改上次执行时间戳
    now = time.monotonic()  # 用单调时钟，不受系统校时影响
    if now - _last_prune < _prune_interval:  # 还没到 prune 周期就跳过
        return  # 提前返回
    _last_prune = now  # 更新上次 prune 时间戳
    # prune_clients：把超过 client_timeout 没请求的客户端标记离线（其实就是 prune 掉 requests）
    try:  # 异常捕获，prune 失败不应该让 flush 线程崩溃
        prune_clients()  # 清理 requests 表里的超上限旧记录 + clients 表里的离线客户端
    except Exception as e:  # 捕获所有异常，只记日志
        logging.debug("prune_clients 失败（可忽略）：%s", e)
    # prune_old_logs：按 log_retention_days 清理日志文件和 SQLite 里的 requests 旧记录
    try:
        prune_old_logs()  # 超过保留天数的旧请求记录删除
    except Exception as e:
        logging.debug("prune_old_logs 失败（可忽略）：%s", e)


def start_db_flush_thread():
    """启动后台批量 flush 线程。在 main() 里 init_db() 之后调用一次即可。"""
    global _db_flush_thread  # 允许修改线程句柄
    # daemon=True：主进程退出时自动杀死此线程（虽然我们有 __SHUTDOWN__ 哨兵做优雅退出，
    # 但 daemon 是保险——万一主线程崩溃没走到 request_shutdown，也不会僵尸进程）
    _db_flush_thread = threading.Thread(
        target=_db_flush_loop,  # 线程入口函数
        name="db_flush",  # 线程名（日志/调试时可见）
        daemon=True,  # 守护线程，随主进程退出
    )
    _db_flush_thread.start()  # 启动线程


def flush_now():
    """把 _db_queue 里当前积压的写入项立即落盘（不等 flush 线程的攒批超时）。

    场景：main.finally 里主动 drain 队列、配置热重载前确保 DB 状态一致。

    实现说明：flush 线程（_db_flush_loop）与本函数并发消费同一个 ns._db_queue，
    这里用非阻塞 get_nowait 取尽"当前可见"的项后一次性提交；谁取到谁写，交错也不会丢数据
    （只是可能多一次 commit）。本函数只能排空队列中尚未被 flush 线程取走的项，flush 线程
    局部未满批的少量数据仍由它自己的超时 flush 负责。

    历史缺陷：旧实现误写成 _db_commit_batch(force=True)，但该函数签名是 (items: list)、
    并无 force 参数 —— 一旦有人为"热重载前落盘"接线即 TypeError（回归雷）。现修正为真正的 drain。
    """
    items = []  # 本次 drain 到的队列元素
    while True:
        try:
            item = ns._db_queue.get_nowait()  # 非阻塞取，避免与 flush 线程抢锁
        except queue.Empty:  # 预期：队列已空，drain 完成
            break
        if isinstance(item, tuple) and len(item) == 1 and item[0] == "__SHUTDOWN__":
            # 不能吞掉退出哨兵（否则 flush 线程再也收不到、无法优雅退出），放回后停止 drain
            try:
                ns._db_queue.put_nowait(item)
            except queue.Full:  # 队列恰好又满了，只能丢弃哨兵返回（极端情况）
                logging.warning("flush_now：队列已满，退出哨兵未能放回")
            break
        items.append(item)
    if items:  # 有数据才写库
        try:
            _db_commit_batch(items)
        except Exception as e:
            logging.error("flush_now 写库失败（不影响主流程）：%s", e)


def stop_db_flush_thread(timeout: float = 3.0):
    """停止 DB flush 线程（先发 __SHUTDOWN__ 哨兵让它 drain 完队列再等它退出）。

    这是优雅关闭链的一环。request_shutdown() 已经发过 __SHUTDOWN__ 了，
    这里额外做的是：等它最多 timeout 秒退出，超时就放弃（daemon 线程会被进程退出自动 kill）。

    Args:
        timeout: 等待 flush 线程退出的最大秒数（默认 3 秒，队列一般不会积压这么多）。
    """
    global _db_flush_thread
    if _db_flush_thread is None or not _db_flush_thread.is_alive():
        return
    # 确保 __SHUTDOWN__ 哨兵已入队（如果 request_shutdown 先跑过，队列里可能已有；
    # 但这里再发一次也无妨——_db_flush_loop 收到后会 break，不会处理两次）
    try:
        ns._db_queue.put_nowait(("__SHUTDOWN__",))
    except queue.Full:  # 预期：队列满了（降级同步写，不丢数据）
        pass  # 队列满了，flush 线程很快会处理完退出，跳过哨兵也没关系
    _db_flush_thread.join(timeout=timeout)
    if _db_flush_thread.is_alive():
        logging.warning("DB flush 线程 %ss 内未退出，放弃等待（daemon 线程会被进程退出自动回收）", timeout)
    else:
        logging.info("DB flush 线程已优雅退出")
    _db_flush_thread = None  # 重置句柄


@contextlib.contextmanager
def _db_conn():  # 自定义 DB 连接上下文管理器：退出时提交并关闭连接（修复 Windows 文件锁泄漏）
    """打开一个独立的 SQLite 连接，退出时提交事务并关闭连接。

    说明：Python sqlite3 的 `with sqlite3.connect(...) as c` 在退出时仅提交/回滚事务、
    并不会关闭连接，Windows 上会导致数据库文件长期被占用（句柄泄漏，api_topology 等
    每 2 秒调用一次会持续累积）。本函数显式 close()，彻底释放文件句柄。
    """
    c = sqlite3.connect(ns.cfg["db_path"])  # 打开独立连接（读/写均适用）
    try:
        yield c  # 交出连接供调用方使用
        c.commit()  # 成功路径提交事务（SELECT 无事务时为空操作）
    finally:  # 无论成败都关闭连接，释放文件句柄
        c.close()


_DB_MAINTAIN_TIMEOUT = 30.0  # 维护类连接（备份/恢复/校验/压缩）的连接超时（秒）


def _open_db(path, **opts):
    """打开一个 SQLite 连接（维护类操作专用：备份/恢复/校验/压缩）。

    集中统一连接参数，避免各调用点重复手写 sqlite3.connect 且参数漂移：
      · timeout：给足等待，避免在授时写入繁忙时维护操作直接报 "database is locked"；
      · check_same_thread=False：维护连接均在调用线程内打开即用即关、不跨线程复用，
        无需该限制，统一关闭更省心；
      · 业务库（_db / _db_conn）的连接参数不在此处管理，不要混用。
    """
    opts.setdefault("timeout", _DB_MAINTAIN_TIMEOUT)
    opts.setdefault("check_same_thread", False)
    return sqlite3.connect(path, **opts)


def record_offset_history(offset: float, delay: float, upstream: str):
    """记录一次成功同步的偏差到 offset_history 表（趋势图数据源）。

    数据库错误静默降级：趋势图是辅助功能，不应影响授时主链路。
    """
    try:
        with _db_lock:
            _db.execute(
                "INSERT INTO offset_history (ts, offset_ms, delay_ms, upstream) VALUES (?,?,?,?)",
                (time.time(), offset * 1000.0, delay * 1000.0, upstream),
            )
            # 按保留天数清理（与日志保留策略一致）
            retention = int(ns.cfg.get("log_retention_days", 30))
            if retention > 0:
                cutoff = time.time() - retention * 86400
                _db.execute("DELETE FROM offset_history WHERE ts < ?", (cutoff,))
            _db.commit()
    except Exception as e:
        logging.debug("记录偏差历史失败: %s", e)


def _percentile(vals: list, p: float) -> float:
    """vals 必须已升序；返回第 p 百分位（线性插值最近秩）。空表返回 0.0。"""
    if not vals:
        return 0.0
    if len(vals) == 1:
        return float(vals[0])
    k = (len(vals) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(vals) - 1)
    frac = k - lo
    return float(vals[lo]) + (vals[hi] - vals[lo]) * frac


def offset_anomaly_threshold_ms() -> float:
    """偏差超阈值判定的统一口径（毫秒）：取自「可接受偏差」设置 max_accept_offset（秒）。

    0 表示「不判异常」。报表 / 趋势图 / 告警三处共用同一把尺子，避免口径分叉
    （历史上告警用 alarm_offset_threshold_ms、趋势图另算，导致"图上没红、告警却响"）。
    注意：与告警的 alarm_offset_threshold_ms 是两套独立设置 —— 这里是授时质量趋势用的
    「可接受偏差」，改配置时二者要分别看待。
    """
    return max(0.0, float(ns.cfg.get("max_accept_offset", 1.0))) * 1000.0


def api_offset_history(range_key: str):
    """查询偏差历史并降采样为趋势图所需的 v1.5.0 对象。

    :param range_key: "1h" / "24h" / "7d"
    :return: {
        "range": 区间键, "span_s": 窗口秒数, "bucket_s": 桶宽秒数,
        "threshold_ms": 超阈值判定的毫秒阈值（取自 max_accept_offset）,
        "points": [{ts, offset_ms(均值), delay_ms, min_ms, max_ms, samples, anomalies}],
        "summary": {samples, avg_ms, p95_abs_ms, max_abs_ms, anomalies}
    }
    桶聚合在 SQLite 内联完成（均值/极值/样本数/超阈值计数），避免把整张表拉回 Python。
    """
    spans = {"1h": 3600, "24h": 86400, "7d": 604800}
    span = spans.get(range_key, 86400)  # 默认 24h
    since = time.time() - span
    # 每桶秒数：目标 ~480 桶；1h → 60s（e2e 据此断言 bucket_s == 60）
    bucket = max(60, span // 480)
    threshold = offset_anomaly_threshold_ms()
    # 统一走 _db_conn()（退出即提交并关闭，修 Windows 文件锁泄漏）
    with _db_conn() as c:
        # 桶聚合：均值 / 极值 / 样本数 / 超阈值计数（CASE 在 SQLite 内联判定；
        # threshold<=0 时整列 0，对应「不判异常」）
        rows = c.execute(
            """
            SELECT CAST(ts / ? AS INTEGER) AS b,
                   AVG(ts), AVG(offset_ms), AVG(delay_ms),
                   MIN(offset_ms), MAX(offset_ms), COUNT(*),
                   SUM(CASE WHEN ? > 0 AND ABS(offset_ms) >= ? THEN 1 ELSE 0 END)
            FROM offset_history
            WHERE ts >= ?
            GROUP BY b ORDER BY b
            """,
            (bucket, threshold, threshold, since),
        ).fetchall()
        # 窗口级原始偏差（算 summary 的均值 / P95 / 峰值 / 异常总数，需全量）
        raw = [r[0] for r in c.execute(
            "SELECT offset_ms FROM offset_history WHERE ts >= ?", (since,)).fetchall()]
    points = [
        {"ts": round(r[1], 1), "offset_ms": round(r[2], 2), "delay_ms": round(r[3], 2),
         "min_ms": round(r[4], 2), "max_ms": round(r[5], 2),
         "samples": r[6], "anomalies": int(r[7] or 0)}
        for r in rows
    ]
    abs_raw = sorted(abs(v) for v in raw)
    summary = {
        "samples": len(abs_raw),
        "avg_ms": round(sum(raw) / len(raw), 2) if raw else 0.0,
        "p95_abs_ms": round(_percentile(abs_raw, 95), 2) if abs_raw else 0.0,
        "max_abs_ms": abs_raw[-1] if abs_raw else 0.0,
        # 阈值 0 = 不判异常，整窗 anomalies 归零（与桶内 CASE 口径一致）
        "anomalies": (sum(1 for v in abs_raw if v >= threshold) if threshold > 0 else 0),
    }
    return {
        "range": range_key, "span_s": span, "bucket_s": bucket,
        "threshold_ms": threshold, "points": points, "summary": summary,
    }


def record_sync_audit(client_ip: str, recv_ts: float, req_data: bytes):
    """从 NTP 请求中提取客户端发送时戳，计算表观偏差并写入同步审计表。

    设计要点：
    - 表观偏差 = 服务器接收时刻 - 客户端发送时戳（含网络延迟，局域网内可近似
      视为客户端时钟偏差；对标商用软件的同步审计追踪）。
    - 节流：每客户端 60 秒最多记一条（_AUDIT_THROTTLE_S），防止高频客户端刷表。
    - 容错：客户端时戳无效（全 0）或偏差超 24 小时（垃圾数据）时只记 IP 不记偏差。
    """
    now = time.time()
    if now - _audit_last.get(client_ip, 0) < _AUDIT_THROTTLE_S:
        return  # 节流窗口内，跳过
    _audit_last[client_ip] = now  # 记录本次审计时间
    client_tx = None  # 客户端发送时戳（Unix 秒）
    apparent_ms = None  # 表观偏差（毫秒）
    if len(req_data) >= 48:
        sec, frac = struct.unpack("!II", req_data[40:48])  # 请求报文 Transmit Timestamp
        if sec > 0:
            client_tx = (sec - ns.NTP_EPOCH) + frac / 2 ** 32  # NTP 时戳转 Unix 秒
            apparent_ms = (recv_ts - client_tx) * 1000.0  # 表观偏差
            if abs(apparent_ms) > 86400_000:
                # 偏差超 24 小时：客户端未同步或时戳为垃圾数据，标记为无效
                client_tx = None
                apparent_ms = None
    try:
        with _db_lock:
            _db.execute(
                "INSERT INTO client_sync_audit (ts, client_ip, client_tx, apparent_offset_ms, server_offset_ms) "
                "VALUES (?,?,?,?,?)",
                (recv_ts, client_ip, client_tx, apparent_ms, ns.get_offset() * 1000.0),
            )
            # 按日志保留天数清理旧审计记录
            retention = int(ns.cfg.get("log_retention_days", 30))
            if retention > 0:
                _db.execute("DELETE FROM client_sync_audit WHERE ts < ?",
                            (now - retention * 86400,))
            _db.commit()
    except Exception as e:
        logging.debug("记录同步审计失败: %s", e)  # 审计失败不影响授时主链路


def api_sync_audit(limit: str, ip: str = None):
    """查询客户端同步审计记录（默认最近 200 条，可按 IP 过滤）。"""
    try:
        lim = min(max(1, int(limit)), 2000)
    except (ValueError, TypeError):
        lim = 200
    with _db_conn() as c:  # 统一连接生命周期（退出即提交并关闭，修 Windows 文件锁泄漏）
        if ip:
            rows = c.execute(
                "SELECT ts, client_ip, client_tx, apparent_offset_ms, server_offset_ms "
                "FROM client_sync_audit WHERE client_ip = ? ORDER BY ts DESC LIMIT ?",
                (ip, lim)).fetchall()
        else:
            rows = c.execute(
                "SELECT ts, client_ip, client_tx, apparent_offset_ms, server_offset_ms "
                "FROM client_sync_audit ORDER BY ts DESC LIMIT ?",
                (lim,)).fetchall()
    return [
        {
            "ts": r[0],
            "client_ip": r[1],
            "client_tx": r[2],
            "apparent_offset_ms": round(r[3], 1) if r[3] is not None else None,
            "server_offset_ms": round(r[4], 1) if r[4] is not None else None,
        }
        for r in rows
    ]


# ----------------------------------------------------------------------
# 给新手：这是"记一笔访问"的入口，每次有设备来对时就会被调用。
# 它不直接写数据库（写盘慢），只把这次访问塞进队列就立刻返回。
# 下面的 try/except 是兜底：队列塞满了说明后台写不过来，就改成当场写
# 一次库，宁可这次慢一点也不丢记录；万一连当场写也失败，只记一条警告，
# 绝不让报时主循环因为它停住。
# ----------------------------------------------------------------------
def log_request(client_ip, client_port, version, mode, offset):
    """记录一次 NTP 客户端请求到数据库（请求表 + 客户端表）。

    v1.2.7 重构：不再直接写库，而是往 ns._db_queue 队列里塞元组。
    后台 flush 线程攒够 BATCH 条再批量 executemany + 单次 commit。
    这样 NTP 主循环（ntp_udp.ntp_server_loop）完全不被磁盘 IO 阻塞。
    """
    global _ntp_requests_total
    _ntp_requests_total += 1  # Prometheus 计数器：NTP 请求总数（内存自增，无 IO）
    now = time.time()  # 记录请求时间戳（墙上时钟）
    # 构造入队元组：("NTP", (ts, client_ip, client_port, version, mode, offset))
    # 为什么用元组而不是 dict：元组更小（内存占用少 ~40%）、解包更快，高频路径上有细微优势
    item = ("NTP", (now, client_ip, client_port, version, mode, offset))
    try:  # 开启异常捕获，保护易错代码
        # put_nowait：非阻塞入队，满了直接抛 queue.Full（不 wait，避免阻塞主循环）
        ns._db_queue.put_nowait(item)  # 往批量写入队列塞数据，交给后台 flush 线程
    except queue.Full:  # 队列满了（超过 _DB_QUEUE_MAX 条积压），降级为同步写一次
        # 队列满说明后台 flush 跟不上了（磁盘慢或 CPU 忙），这时不能丢数据——
        # 直接拿 _db_lock 往库里写一次，虽然慢但不会丢。
        alarm.infra_failure("写库队列积压",
                            "写库队列已满，请求日志改走同步写（后台写入可能跟不上）")
        try:
            with _db_lock:  # 加锁（flush 线程可能正在 commit，要等它完成）
                _db.execute(  # 单条 INSERT（只写 requests 表，clients 表会在下次 flush 里合并）
                    "INSERT INTO requests (ts, client_ip, client_port, version, mode, offset) VALUES (?,?,?,?,?,?)",
                    item[1],  # (now, client_ip, client_port, version, mode, offset)
                )
                _db.commit()  # 立即 commit
        except Exception as e:
            logging.warning("NTP 请求日志降级同步写也失败：%s", e)  # 连降级都失败，记一下
            alarm.infra_failure("数据库写库",
                                "队列已满且降级同步写也失败：%s，本条记录丢失" % e)


def prune_clients():
    """清理长期离线客户端（超过超时 10 倍视为永久离开，仅保留统计意义不强则删除）"""
    cutoff = time.time() - ns.cfg["client_timeout"] * 10
    with _db_lock:
        _db.execute("DELETE FROM clients WHERE last_seen < ?", (cutoff,))
        _db.commit()


def prune_old_logs():
    """清理超期日志记录（按 log_retention_days 配置，0=永不清理）"""
    if ns.cfg.get("log_retention_days", 30) <= 0:
        return  # 0 或负数表示永不清理
    cutoff = time.time() - ns.cfg["log_retention_days"] * 86400
    with _db_lock:
        cur1 = _db.execute("DELETE FROM requests WHERE ts < ?", (cutoff,))
        cur2 = _db.execute("DELETE FROM modbus_requests WHERE ts < ?", (cutoff,))
        deleted = cur1.rowcount + cur2.rowcount
        if deleted > 0:
            _db.commit()
            logging.info("已清理 %d 条过期日志记录（>%d天）", deleted, ns.cfg["log_retention_days"])

# ======================================================================
# 数据库：连接 / 建表 / 写入锁（P3 从 ntp_server.py「数据库」段并入）
# ======================================================================
import os  # init_db：数据库目录与库文件路径处理


def _apply_perf_pragmas():
    """SQLite 性能调优 PRAGMA（v1.2.7 新增，高并发 NTP 场景刚需）。

    由 init_db() 在建表之前调用 —— 顺序是有讲究的：mmap_size 必须在 CREATE TABLE
    之前下发，否则对已建的表不生效。

    为什么整段抽出来：这 7 条 PRAGMA 的取舍理由占了近 20 行注释（每条都是踩坑后的结论），
    混在建表流程里会把 init_db 的阅读节奏打断；抽出来后两者各自可读，且不影响任何行为。
    """
    # journal_mode=WAL：Write-Ahead Logging，写操作先追加到 WAL 文件而非直接改主库；
    # 读操作始终读主库快照，与写完全并行，不会互相阻塞。
    # 默认 DELETE 模式下每次写都要独占锁，NTP 几百 pps 时会出现"写堵住读"。
    _db.execute("PRAGMA journal_mode = WAL")
    # synchronous=NORMAL：比 FULL 少一次 fsync，崩溃最多丢最后几 ms 数据；
    # 本场景是日志记录，丢几个请求记录可接受（反正有 max_log_rows 上限）。
    # 注意：TRUNCATE 模式下 WAL 不生效，NORMAL 才是 WAL 下最安全的折中。
    _db.execute("PRAGMA synchronous = NORMAL")
    # busy_timeout=5000：其他线程/进程持有锁时，最多等 5 秒不抛 BusyError；
    # WAL 下极少触发（写不阻塞读），但多进程场景（面板 Web + NTP 主循环）保险。
    _db.execute("PRAGMA busy_timeout = 5000")
    # temp_store=MEMORY：临时表和索引放内存，减少磁盘 IO；NTP 请求日志无复杂查询，安全。
    _db.execute("PRAGMA temp_store = MEMORY")
    # cache_size=-64000：缓存 64MB（负值=KB），频繁查询（客户端列表、趋势图）复用页。
    _db.execute("PRAGMA cache_size = -64000")
    # mmap_size=268435456：256MB 内存映射，让热点页直接在虚拟内存里访问，减少 syscall。
    # 注意：mmap 必须在 CREATE TABLE 之前设，否则不生效。
    _db.execute("PRAGMA mmap_size = 268435456")
    # foreign_keys=ON：虽然当前没有外键，但显式开启是好习惯，将来加关联表时不踩坑。
    _db.execute("PRAGMA foreign_keys = ON")


# ----------------------------------------------------------------------
# 给新手：开机时调用一次，把"记账本"准备好。
# 流程：打开（没有就创建）logs 下的数据库文件 → 建好需要的表和索引 →
# 设好并发读写的规矩。之后各处才敢往里写记录。
# 关键判断：表已经存在就跳过创建，不会覆盖已有的历史数据。
# ----------------------------------------------------------------------
def close_db():
    """L7：显式关闭持久数据库连接，确保 WAL 优雅落盘并释放文件句柄。

    由 _shutdown_cleanup 与 atexit 调用；重复调用安全（第二次直接返回）。
    """
    global _db
    db = _db
    _db = None
    if db is None:
        return
    try:
        db.commit()
    except Exception:
        pass
    try:
        db.close()
    except Exception as e:
        logging.warning("关闭数据库时出错（可忽略）：%s", e)


def init_db():
    """初始化 SQLite 数据库：创建表结构和索引、开启 WAL 模式与性能 PRAGMA"""
    global _db
    os.makedirs(os.path.dirname(ns.cfg["db_path"]), exist_ok=True)
    # check_same_thread=False 允许多线程共享连接（本文件里用 _db_lock 串行化写操作）
    _db = sqlite3.connect(ns.cfg["db_path"], check_same_thread=False)
    # PRAGMA 必须在 CREATE TABLE 之前下发，故整体在 _apply_perf_pragmas() 中一次完成
    _apply_perf_pragmas()
    # 请求记录表：每次 NTP 请求写入一条
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS requests (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           REAL,
            client_ip    TEXT,
            client_port  INTEGER,
            version      INTEGER,
            mode         INTEGER,
            offset       REAL
        )
        """
    )
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS clients (
            ip             TEXT PRIMARY KEY,
            first_seen     REAL,
            last_seen      REAL,
            prev_seen      REAL,         -- 倒数第二次请求时间（用于观察请求间隔）
            request_count  INTEGER DEFAULT 0,
            note           TEXT,          -- 设备备注（设备台账里的"名字"，如"3号线 PLC"；
                                          -- v1.2.12 起编辑入口统一在「客户端管理 → 纯授时设备」）
            acl            TEXT,          -- 设备访问控制标记（v1.2.12）：''=未设置 / 'allow' / 'deny'
            denied_count   INTEGER DEFAULT 0  -- 被拒绝授时的请求次数（v1.2.12）：
                                              -- 用于看清"设备还在敲门、只是被挡了"，而不是误以为它离线
        )
        """
    )
    _db.commit()
    # 兼容旧数据库：若 clients 表缺少历史新增字段则动态添加
    try:
        cols = [row[1] for row in _db.execute("PRAGMA table_info(clients)").fetchall()]
        if "prev_seen" not in cols:
            _db.execute("ALTER TABLE clients ADD COLUMN prev_seen REAL")
            _db.commit()
        if "note" not in cols:  # 条件判断：条件成立时执行（v1.2.4 新增：客户端备注）
            _db.execute("ALTER TABLE clients ADD COLUMN note TEXT")  # 执行 SQL 语句：备注文本
            _db.commit()
        if "acl" not in cols:  # 条件判断：条件成立时执行（v1.2.12 新增：设备访问控制标记）
            _db.execute("ALTER TABLE clients ADD COLUMN acl TEXT")
            _db.commit()
        if "denied_count" not in cols:  # 条件判断：条件成立时执行（v1.2.12 新增：被拒请求计数）
            _db.execute("ALTER TABLE clients ADD COLUMN denied_count INTEGER DEFAULT 0")
            _db.commit()
    except (sqlite3.OperationalError, sqlite3.IntegrityError):  # 预期：(sqlite3.OperationalError, sqlite3.IntegrityError)（未知具体类型，兜底）
        # ALTER TABLE 失败的合法原因：
        #   OperationalError —— 数据库被锁（极少发生，此处在 init_db 串行启动期）
        #   IntegrityError —— 历史版本 SQLite ALTER 不支持（本项目最低 3.33 支持）
        # 启动期的 schema 兼容处理，失败了就忽略，后续 CREATE INDEX / SELECT 都会兜底
        pass
    _db.execute("CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts)")
    _db.execute("CREATE INDEX IF NOT EXISTS idx_req_ip ON requests(client_ip)")
    # Modbus 请求记录表
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS modbus_requests (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           REAL,
            client_ip    TEXT,
            client_port  INTEGER,
            unit_id      INTEGER,
            func_code    INTEGER,
            start_addr   INTEGER,
            quantity     INTEGER,
            exception    INTEGER        -- NULL=正常，非 NULL=异常码
        )
        """
    )
    _db.execute("CREATE INDEX IF NOT EXISTS idx_mb_ts ON modbus_requests(ts)")
    _db.execute("CREATE INDEX IF NOT EXISTS idx_mb_ip ON modbus_requests(client_ip)")
    # 偏差历史表：每次成功上游同步写入一条，供面板趋势图展示
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS offset_history (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         REAL,
            offset_ms  REAL,
            delay_ms   REAL,
            upstream   TEXT
        )
        """
    )
    _db.execute("CREATE INDEX IF NOT EXISTS idx_oh_ts ON offset_history(ts)")
    # 客户端同步审计表：追踪每个客户端的同步时刻与表观偏差
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS client_sync_audit (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            ts                 REAL,
            client_ip          TEXT,
            client_tx          REAL,            -- 客户端请求中的发送时戳（Unix 秒，无效为 NULL）
            apparent_offset_ms REAL,            -- 表观偏差（服务器时间 - 客户端时戳，含网络延迟，无效为 NULL）
            server_offset_ms   REAL             -- 记录时服务器自身偏移（评估下发时间的质量）
        )
        """
    )
    _db.execute("CREATE INDEX IF NOT EXISTS idx_csa_ts ON client_sync_audit(ts)")
    _db.execute("CREATE INDEX IF NOT EXISTS idx_csa_ip ON client_sync_audit(client_ip)")
    # 受管客户端注册表：记录已与中心建立联系（心跳）的授时终端。
    # 【注意】不要与上面的 clients 表混用 —— 那张表以 IP 为主键，记录的是「谁来过 NTP 请求」，
    # 用于网络拓扑面板；本表以机器码为主键，记录的是「谁装了我们的客户端」，用途完全不同。
    # 之所以用机器码而非 IP：现场多为 DHCP，IP 会漂移；机器码取自硬件指纹，重装系统也稳定。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS managed_clients (
            machine_code    TEXT PRIMARY KEY,   -- 机器码（客户端唯一标识）
            hostname        TEXT,               -- 主机名
            ip              TEXT,               -- 最近一次心跳的来源 IP
            client_version  TEXT,               -- 客户端上报的版本号
            os_info         TEXT,               -- 操作系统版本描述
            first_seen      REAL,               -- 首次心跳时间
            last_seen       REAL,               -- 最近心跳时间
            last_offset     REAL,               -- 上次同步偏差（秒，NULL=未知）
            last_delay      REAL,               -- 上次同步往返延迟（秒）
            applied_rev     INTEGER DEFAULT 0,  -- 客户端已应用的配置版本号
            autostart       INTEGER,            -- 是否已开启开机自启（0/1，NULL=未知）
            target_version  TEXT,               -- 管理员下发的目标版本（NULL=不下发升级）
            upgrade_state   TEXT,               -- 升级状态：''=未下发 pending=已下发 done=成功 failed=失败
            upgrade_msg     TEXT,               -- 升级结果说明（客户端回报，失败原因在此）
            upgrade_ts      REAL,               -- 状态最近更新时间
            note            TEXT,               -- 管理员备注
            mac             TEXT,               -- 客户端自报的 MAC 地址（v1.6.6 新增）
            custom_name     TEXT,               -- 客户端自报的自定义名称（v2.0.0，可为空）
            display_name    TEXT,               -- 中心设置的显示名称（v2.0.0，空=按自定义名称/主机名降级）
            services_json   TEXT,               -- 客户端内置 NTP/Modbus 服务状态与下游统计（v2.0.0，JSON）
            services_ts     REAL                -- 上述服务状态最近上报时间（v2.0.0）
        )
        """
    )
    # 兼容旧数据库：managed_clients 表缺少新列时动态添加
    # （现场升级时数据库是旧结构，不能要求手工重建）
    try:
        mcols = [row[1] for row in _db.execute("PRAGMA table_info(managed_clients)").fetchall()]
        for col, decl in (("mac", "TEXT"), ("custom_name", "TEXT"), ("display_name", "TEXT"),
                          ("services_json", "TEXT"), ("services_ts", "REAL")):
            if col not in mcols:
                _db.execute("ALTER TABLE managed_clients ADD COLUMN %s %s" % (col, decl))
        _db.commit()
    except (sqlite3.OperationalError, sqlite3.IntegrityError):
        pass  # 启动期的 schema 兼容处理，失败即忽略（后续 SELECT 走 _row_to_dict 兜底）
    # 下发策略表（单行）：全中心共用一份，客户端配置因此可"一处修改、全网生效"。
    # 用版本号 rev 而非逐个客户端标记：客户端上报 applied_rev，小于此值即需下发，
    # 天然幂等（重复心跳不会重复应用），客户端重装后也能自动追平配置。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS client_policy (
            id          INTEGER PRIMARY KEY CHECK (id = 1),  -- 恒为 1，保证单行
            config_json TEXT,                 -- 下发给客户端的配置项（JSON）
            config_rev  INTEGER DEFAULT 0,    -- 策略版本号（每次修改递增）
            updated_at  REAL                  -- 最近修改时间
        )
        """
    )
    _db.execute("INSERT OR IGNORE INTO client_policy (id, config_json, config_rev, updated_at) VALUES (1, '{}', 0, 0)")
    # 面板用户表（多用户 + 角色权限）。
    # 为什么仍保留 config.ini 的 admin_user/admin_password：它是**引导账号**，
    # 保证「首次部署」「数据库被换掉/损坏」这两种情况下依然登得进面板 ——
    # 若把它也搬进库、而库又没了，客户会被永久锁在门外，这是不可接受的。
    # 因此本表只承载"额外的、可管理的账号"，引导账号不进表（也就不会两处不同步）。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username      TEXT PRIMARY KEY,
            password_hash TEXT,                 -- pbkdf2 存储串（由 webauth.pbkdf2_hash 产出）
            role          TEXT,                 -- admin / operator / viewer
            enabled       INTEGER DEFAULT 1,    -- 0=停用（保留账号与审计痕迹，不物理删除）
            created_at    REAL,
            last_login    REAL,                 -- 最近成功登录时间（识别僵尸账号）
            totp_secret   TEXT,                 -- TOTP 共享密钥（base32；未绑定为 NULL）
            totp_enabled  INTEGER DEFAULT 0     -- 是否已启用双因素认证
        )
        """
    )
    # API 访问令牌表（免会话的机器凭证，供外部平台/自动化集成）。
    # 只存 SHA-256 摘要，明文令牌仅在创建时返回一次 —— 与口令同样的理由：
    # 库被拖走后不能直接拿来调用接口。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS api_tokens (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT,                   -- 令牌用途说明（"Zabbix 采集""Ansible 巡检"）
            token_hash  TEXT UNIQUE,            -- SHA-256(明文令牌)
            role        TEXT,                   -- 令牌权限角色（与面板用户同构）
            created_at  REAL,
            created_by  TEXT,                   -- 创建者（审计用）
            expires_at  REAL,                   -- NULL=永久
            last_used   REAL,                   -- 最近使用时间（识别僵尸令牌）
            last_ip     TEXT                    -- 最近使用来源 IP
        )
        """
    )
    # 双因素认证（TOTP）表：按用户名存密钥，**与 users 表分离**。
    # 为什么不复用 users 表的 totp_secret 列：引导管理员刻意不在 users 表里
    # （库损坏时仍要能登录），若 TOTP 只认 users 表，就等于"最该保护的账号
    # 永远无法启用二次验证"。本表让两类账号一视同仁。
    # last_step 用于防重放：同一 30 秒窗口内的码只能成功一次。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS user_totp (
            username   TEXT PRIMARY KEY,
            secret     TEXT,                    -- base32 共享密钥（绝不出库、不回显）
            enabled    INTEGER DEFAULT 0,       -- 0=已生成未确认 / 1=已启用
            created_at REAL,
            last_step  INTEGER DEFAULT 0        -- 最近一次成功校验的步号（防同窗口重放）
        )
        """
    )
    # 告警事件表（v1.5.0 新增）：append-only 的告警事件流，trigger / recovery 逐条记。
    # 详细设计取舍见本文件「告警事件持久化」段落头部的注释。
    _db.execute(
        """
        CREATE TABLE IF NOT EXISTS alarm_events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         REAL,              -- 事件时刻（time.time()）
            level      TEXT,              -- INFO / WARNING / ERROR / RECOVERY
            kind       TEXT,              -- trigger=触发 / recovery=恢复
            title      TEXT,              -- 告警标题（触发与恢复的配对键，必须完全一致）
            message    TEXT,              -- 说明文本
            duration   REAL               -- 仅 recovery 行有值：持续秒数
        )
        """
    )
    # 索引：面板三类查询都会用到 —— 按时间倒序翻页、按级别筛、按 title 配对找"未恢复"
    _db.execute("CREATE INDEX IF NOT EXISTS idx_alarm_ts ON alarm_events(ts)")
    _db.execute("CREATE INDEX IF NOT EXISTS idx_alarm_title ON alarm_events(title, ts)")
    _db.commit()


# ======================================================================
# 告警事件持久化（v1.5.0 功能迭代①：运维可见性）
#
# ■ 为什么必须落库
#     告警此前只有三处痕迹：内存聚合统计（24h 滑动窗口）、告警文件、应用日志。
#     三者都不足以回答现场最常问的那句话 ——
#       "上周三下午那次偏差告警持续了多久？后来好了没有？"
#     内存态一重启即失；纯文本文件不便按级别/时间/关键词检索，也无法导出成表。
#     v1.4.x 在没有重启的情况下能看到"今天触发过几次"，重启后连这个都归零。
#
# ■ 为什么记的是"事件流"而不是"告警单"
#     trigger / recovery 逐条 append，不在同一行上原地改状态。
#     理由：状态可以由事件流**推导**（title 最后一条是 trigger 就还没恢复），
#     反过来则不成立 —— 覆盖式更新会丢掉"反复触发了几次、每次持续多久"。
#     代价是查询要配对，收益是这一张表同时能答"当前有没有未恢复"、
#     "历史上最久的一次持续多久"、"某天一共触发几次"三类问题。
#
# ■ 为什么走同步直写、不用攒批队列
#     告警是**低频**事件（不像 NTP 请求动辄几百 pps），攒批省下的那次 fsync 毫无意义；
#     而攒批的两个副作用代价很大：
#       ① 最多 1 秒不可见（面板"进行中告警"会短暂对不上）；
#       ② flush 线程未启动时**永不落盘** —— 测试环境正是这种情况，会得到"测试通过、
#          现场才发现告警没记录"的假绿。
# ======================================================================
_ALARM_TRIGGER = "trigger"    # 事件类型：告警触发
_ALARM_RECOVERY = "recovery"  # 事件类型：告警恢复（与触发配对，形成故障闭环）

# 「什么算未恢复」的判据来自告警域，**不在此处另立一份**（见函数内注释）。
# 兜底值只在告警域不可用时生效（例如单测单独 import 本模块），取值与 alarm.py 保持一致。
_FALLBACK_TRACK_LEVELS = ("WARNING", "ERROR")
_FALLBACK_EVENT_TITLES = ("系统时钟被外部修改",)


def _condition_alarm_filters() -> tuple:
    """取「条件态告警」的两个筛选维度：允许的级别 + 需排除的事件型标题。

    为什么不在这里写死而是从 alarm 域取：判据只能有一处定义。
    alarm.is_condition_alarm() 与这里若各写一份，将来加一条"事件型标题"
    （比如新增"检测到 NTP 放大攻击"）时必然只改一处，症状是面板上多出
    永不消失的未恢复条目 —— 这类不一致极难被人工发现。

    惰性导入：storage 在很早期就被主模块导入，而 alarm 域依赖 licensing 等域，
    在模块导入期反向 import 会形成导入环。函数内 import 每次开销可忽略（有 sys.modules 缓存）。
    """
    try:
        import alarm
        return (tuple(alarm._ALARM_TRACK_LEVELS), tuple(alarm._ALARM_EVENT_TITLES))
    except Exception as e:  # 兜底：告警域不可用时也不能让存储域查不了
        logging.debug("读取告警域条件态判据失败（用兜底值）: %s", e)
        return (_FALLBACK_TRACK_LEVELS, _FALLBACK_EVENT_TITLES)


def _alarm_last_kind_sql() -> str:
    """该标题**最新一条事件**的类型（trigger / recovery）。"""
    return ("(SELECT x.kind FROM alarm_events x WHERE x.title = alarm_events.title "
            " ORDER BY x.ts DESC, x.id DESC LIMIT 1)")


def _alarm_last_trigger_level_sql() -> str:
    """该标题**最近一次触发**的级别 —— 判"是不是条件态告警"必须用这个，而不是当前行的级别。

    为什么不能用当前行的 level：recovery 行落库时 level 记的是 "RECOVERY"，
    拿它去比 `level IN ('WARNING','ERROR')` 会把恢复行整批滤掉，
    症状是 `state=closed` 只剩触发行 —— "完整经过"悄悄缺了一半，且不报任何错。
    """
    return ("(SELECT x.level FROM alarm_events x WHERE x.title = alarm_events.title "
            " AND x.kind = 'trigger' ORDER BY x.ts DESC, x.id DESC LIMIT 1)")


def _condition_alarm_sql() -> tuple:
    """「该标题属于条件态告警」的 SQL 条件与参数（不含 state 自身那半截）。

    与 alarm.is_condition_alarm() 同义：级别 ∈ 跟踪级别，且标题不在一次性事件型列表里。
    返回 (sql 片段, 参数列表)；调用方负责把它 AND 进 WHERE 并把参数按出现顺序拼好。
    """
    lv, evt = _condition_alarm_filters()
    sql = "%s IN (%s) AND title NOT IN (%s)" % (
        _alarm_last_trigger_level_sql(),
        ",".join("?" * len(lv)), ",".join("?" * len(evt)))
    return sql, list(lv) + list(evt)


def record_alarm_event(level: str, kind: str, title: str, message: str, duration=None) -> bool:
    """把一次告警事件追加进 alarm_events 表。

    Args:
        level: 级别（INFO / WARNING / ERROR / RECOVERY）。
        kind: _ALARM_TRIGGER 或 _ALARM_RECOVERY。
        title: 告警标题 —— 触发与恢复靠它配对，**必须完全一致**。
        message: 说明文本。
        duration: 仅恢复行有意义：从触发到恢复的持续秒数。

    Returns:
        是否写入成功。**告警主链路不能因为写库失败而中断** ——
        库里记不下还可以靠告警文件与应用日志兜底，但告警本身该发还得发。
    """
    try:
        with _db_lock:
            _db.execute(
                "INSERT INTO alarm_events (ts, level, kind, title, message, duration) "
                "VALUES (?,?,?,?,?,?)",
                (time.time(), (level or "").upper(), kind, title, message, duration))
            _db.commit()
        return True
    except Exception as e:
        logging.warning("告警事件写库失败（不影响告警发送）: %s", e)
        return False


def _alarm_where(level=None, kind=None, state=None, keyword=None, start=None, end=None):
    """按筛选条件拼出 WHERE 子句与参数（纯函数，便于单测）。

    state 的语义（与事件流模型对齐）：
        "open"    → 该 title 的最后一条事件是 trigger，即"至今未恢复"
        "closed"  → 该 title 的最后一条事件是 recovery
    实现方式是用相关子查询取该 title 的最新一条事件的 kind 作对照，
    而不是"有 recovery 就算恢复"—— 后者在"触发→恢复→再触发"时会误判成已恢复。

    注意 state 只对**条件态**告警有意义，故同时套上 alarm.is_condition_alarm() 的两个判据
    （级别 + 排除事件型标题）：
      · INFO 事件（如"新客户端接入"）没有"恢复"这个动作，若纳入 open，
        就会出现"顶部横幅说当前无未恢复告警，下面的表格按未恢复筛却列出好几行"的自相矛盾；
      · 要查这类事件就不带 state 条件（它们仍完整保留在事件流里，不会被这条筛选隐藏掉什么）。
    """
    cond, args = [], []
    if level:
        cond.append("level = ?")
        args.append(str(level).upper())
    if kind:
        cond.append("kind = ?")
        args.append(str(kind))
    if keyword:
        cond.append("(title LIKE ? OR message LIKE ?)")
        args.append("%" + str(keyword) + "%")
        args.append("%" + str(keyword) + "%")
    if start is not None:
        cond.append("ts >= ?")
        args.append(float(start))
    if end is not None:
        cond.append("ts <= ?")
        args.append(float(end))
    if state in ("open", "closed"):
        # 条件态的判据锚在"该标题最近一次触发的级别"上，不用当前行的 level（见该函数注释）
        cond.append("%s %s '%s'" % (_alarm_last_kind_sql(),
                                    "=" if state == "open" else "!=", _ALARM_TRIGGER))
        sql, a = _condition_alarm_sql()
        cond.append(sql)
        args.extend(a)
    return (" AND ".join(cond) if cond else "1=1"), args


# parse_ts_arg 已迁入 util_time（时间格式化单一数据源）；这里只做再导出，
# 保证 `storage.parse_ts_arg` 与既有调用/测试签名不变。
from util_time import parse_ts_arg  # noqa: F401  (域模块再导出，供调用方与测试沿用 storage.parse_ts_arg)


def api_alarm_query(level=None, kind=None, state=None, keyword=None,
                    start=None, end=None, limit=200, offset=0) -> dict:
    """查询告警事件（含分页总数、级别分布、未恢复清单）。

    返回结构（面板与 CSV 导出共用同一份筛选逻辑，避免"界面看得到的和导出的不一致"）：
        events  —— 当前页事件（含推导出的 cleared 标志与持续时长文本）
        total   —— 匹配总条数（分页用）
        by_level/by_kind —— 当前筛选下的分布
        unresolved —— 未恢复告警清单（不受分页影响，供页面顶部常驻展示）
        silence —— 告警静默状态（一并带回，省一次请求）
    """
    try:
        limit = max(1, min(int(limit or 200), 2000))
    except (TypeError, ValueError):
        limit = 200
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0

    where, args = _alarm_where(level, kind, state, keyword,
                               parse_ts_arg(start), parse_ts_arg(end))
    out = {"events": [], "total": 0, "by_level": {}, "by_kind": {},
           "unresolved": [], "silence": {}}
    try:
        with _db_conn() as c:
            out["total"] = c.execute(
                "SELECT COUNT(*) FROM alarm_events WHERE " + where, args).fetchone()[0]
            rows = c.execute(
                "SELECT id, ts, level, kind, title, message, duration FROM alarm_events "
                "WHERE " + where + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                args + [limit, offset]).fetchall()
            for r in rows:
                ts = float(r[1] or 0)
                out["events"].append({
                    "id": r[0],
                    "ts": ts,
                    "iso": util_time.fmt_dt(ts),
                    "level": r[2] or "",
                    "kind": r[3] or "",
                    "title": r[4] or "",
                    "message": r[5] or "",
                    "duration": r[6],
                    "duration_text": (_format_secs(r[6]) if r[6] is not None else ""),
                    "cleared": (r[3] == _ALARM_RECOVERY),
                })
            for col, key in (("level", "by_level"), ("kind", "by_kind")):
                for v, n in c.execute(
                        "SELECT %s, COUNT(*) FROM alarm_events WHERE %s GROUP BY %s "
                        "ORDER BY COUNT(*) DESC" % (col, where, col), args).fetchall():
                    out[key][v or ""] = n

            # 未恢复清单：每个 title 取"最后一次 recovery 之后的第一次 trigger"作为起始时刻。
            # 直接 MIN(ts) 会把上一轮已恢复的那段也算进来，导致显示的"持续时长"越滚越大。
            #
            # 「什么算未恢复」必须与 alarm.is_condition_alarm() 完全一致，故两个判据都取自告警域：
            #   · 最近一次触发的级别限于 WARNING/ERROR —— INFO 是"事件"（如同新客户端接入），
            #     没有解除动作，登记进去就是一条永不消失的未恢复条目；
            #   · 排除一次性事件型标题（如"系统时钟被外部修改"）。
            # 判据不过滤的对象是**标题**（某标题最近一次触发是什么级别），不是某一行 ——
            # 这一点由 _condition_alarm_sql() 内部保证。
            extra_sql, extra_args = _condition_alarm_sql()
            un_where = "%s = '%s' AND %s" % (_alarm_last_kind_sql(), _ALARM_TRIGGER, extra_sql)
            # count 只数 trigger 行（不是 COUNT(*)）：recovery 行属于同一次故障的收尾记录，
            # 算进去会让"累计次数"虚高。对运维而言"同一告警累计触发 2 次以上"才是有效信号
            # —— 说明故障在反复抖动（flapping），需要排查根因而不是反复点恢复。
            # ⚠ 参数顺序：SQLite 按 `?` 在语句中**出现的先后**绑定，SELECT 里的
            # `CASE WHEN kind = ?` 排在 WHERE 之前，所以它必须排在参数列表最前。
            count_kind = [_ALARM_TRIGGER]      # SELECT：CASE WHEN kind = ?
            for t, lv, cnt, last_ts in c.execute(
                    "SELECT title, level, SUM(CASE WHEN kind = ? THEN 1 ELSE 0 END), MAX(ts) "
                    "FROM alarm_events WHERE " + un_where + " GROUP BY title "
                    "ORDER BY MAX(ts) DESC",
                    tuple(count_kind + extra_args)).fetchall():
                first = c.execute(
                    "SELECT MIN(ts) FROM alarm_events WHERE title = ? AND kind = ? "
                    "AND ts > COALESCE((SELECT MAX(ts) FROM alarm_events "
                    "WHERE title = ? AND kind = ?), 0)",
                    (t, _ALARM_TRIGGER, t, _ALARM_RECOVERY)).fetchone()[0]
                first = float(first or last_ts or 0)
                lv2, msg = c.execute(
                    "SELECT level, message FROM alarm_events WHERE title = ? "
                    "ORDER BY ts DESC, id DESC LIMIT 1", (t,)).fetchone()
                out["unresolved"].append({
                    "title": t, "level": lv2 or lv, "count": int(cnt or 0),
                    "since_iso": util_time.fmt_dt(first),
                    "last_iso": util_time.fmt_dt(float(last_ts or 0)),
                    "duration_seconds": int(max(0, time.time() - first)),
                    "duration_text": _format_secs(time.time() - first),
                    "message": msg or "",
                })
    except Exception as e:
        logging.warning("查询告警事件失败: %s", e)
        out["error"] = str(e)
    # 静默状态顺带带回，省前端一次请求；alarm 域未加载时给个中性值
    try:
        import alarm as _alarm
        out["silence"] = _alarm.get_alarm_silence_status()
    except Exception:
        out["silence"] = {"silenced": False, "remaining_seconds": 0, "reason": ""}
    return out


def _format_secs(seconds) -> str:
    """把秒数格式化为"3小时12分"这类可读文本（告警持续时长展示用）。

    与 alarm._format_duration 同形但各自独立：storage 不应反向依赖 alarm 域，
    且本函数的输入可能为 None（trigger 行没有 duration），需要能安全处理。
    """
    if seconds is None:
        return ""
    s = int(max(0, float(seconds)))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return "%d天%d小时%d分" % (d, h, m)
    if h:
        return "%d小时%d分" % (h, m)
    if m:
        return "%d分%d秒" % (m, s)
    return "%d秒" % s


def prune_alarm_events(days: int = None) -> int:
    """清理超期告警事件（默认沿用 log_retention_days，0=永不清理）。

    为什么复用 log_retention_days 而不是单独配一项：现场运维的心智是
    "这台机器上的历史留 N 天"，日志和告警各配一套只会让人记错。
    真要单独控制，再按需加配置项 —— 现在多一个旋钮反而更容易配错。

    Returns:
        实际删除的行数。字段名与 prune_old_logs 保持一致以便面板复用。
    """
    if days is None:
        days = int(ns.cfg.get("log_retention_days", 30) or 0)
    if days <= 0:
        return 0
    cutoff = time.time() - days * 86400
    try:
        with _db_lock:
            cur = _db.execute("DELETE FROM alarm_events WHERE ts < ?", (cutoff,))
            n = cur.rowcount
            _db.commit()
        if n:
            logging.info("已清理 %d 条过期告警事件（>%d天）", n, days)
        return n
    except Exception as e:
        logging.warning("清理告警事件失败: %s", e)
        return 0


# ======================================================================
# 数据库备份 / 恢复 / 压缩（v1.2.15 新增）
#
# ■ 为什么要有这一段
#     这台设备是"证据生成器"：同步审计、客户端偏差、NTP 请求日志都在 SQLite 里。
#     现场遇到过的两个真实需求：
#       1) 运维要定期把库拷走留存（等保要求审计记录留存 N 个月且异地存放）；
#       2) 现场误删/磁盘故障后要能把库换回去。
#     过去只能靠人手工去 logs/ 目录拷 ntp.db —— 而 WAL 模式下只拷 ntp.db 会**丢最新
#     数据**（新数据在 ntp.db-wal 里没落库），拷出来的是个"看起来正常但落后一截"的
#     文件，这种坑不报错、只在该用时才发现。因此这里统一走 SQLite 在线备份 API。
#
# ■ 与主模块的约定
#     `_db`（写连接）与 `_db_lock` 归本域所有，本段直接使用；日志目录从 ns.cfg 读。
# ======================================================================

_DB_BACKUP_KEEP = 10  # 备份保留份数（超出删除最旧）；可被 db_backup(keep=...) 覆盖


def _log_dir_abs() -> str:
    """把配置里的 log_dir 解析成绝对路径（与主模块 main() 的解析规则保持一致）。

    统一走本函数而不是各自 os.path.isabs 判断：备份目录与文本日志必须在同一处，
    否则面板"日志目录"和"备份目录"会指向两个地方，现场排查时会怀疑人生。
    """
    log_dir = ns.cfg.get("log_dir", "logs") or "logs"
    if not os.path.isabs(log_dir):
        log_dir = os.path.join(ns.BASE_DIR, log_dir)
    os.makedirs(log_dir, exist_ok=True)
    return log_dir


def db_backup_dir() -> str:
    """备份存放目录（logs/db_backups），不存在则创建。"""
    d = os.path.join(_log_dir_abs(), "db_backups")
    os.makedirs(d, exist_ok=True)
    return d


def _validate_db_file(path: str) -> str:
    """校验一个文件"能不能当库用"，返回错误信息；OK 返回空串。

    为什么必须校验：恢复操作会覆盖生产库。若允许把任意文件（甚至是用户误传的
    PNG）恢复进去，重启后服务会因为"file is not a database"直接起不来 ——
    这是"一个错误动作把整机搞死"的典型。所以宁可拒绝，也不冒险覆盖。
    """
    if not os.path.isfile(path):
        return "文件不存在"
    # 纵深防御：恢复路径必须位于备份目录内，禁止用任意 SQLite 文件覆盖生产库
    _rp = os.path.realpath(path)
    _bd = os.path.realpath(db_backup_dir())
    if not (_rp == _bd or _rp.startswith(_bd + os.sep)):
        return "恢复路径必须位于备份目录内（%s）" % _bd
    try:
        with open(path, "rb") as f:
            magic = f.read(16)
    except Exception as e:
        return f"无法读取文件: {e}"
    # SQLite 文件头固定为 "SQLite format 3\x00"
    if not magic.startswith(b"SQLite format 3\x00"):
        return "不是 SQLite 数据库文件（文件头不匹配）"
    try:
        c = _open_db(path)
        try:
            names = {r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        finally:
            c.close()
    except Exception as e:
        return f"数据库无法打开: {e}"
    if not names:
        return "数据库里没有任何表（不像是本程序的库）"
    # 至少要认得出一张本程序的表，避免把别的 SQLite 库恢复进来
    if not (names & {"requests", "clients", "audit_log", "offset_history", "offset_history_v2"}):
        return "库里没有本程序的表（实得：%s）" % sorted(names)[:5]
    return ""


def db_backup(keep: int = _DB_BACKUP_KEEP) -> dict:
    """在线备份当前数据库到 logs/db_backups/ntp_<时间戳>.db。

    用 SQLite 的在线备份 API（`Connection.backup`）而不是文件拷贝：
      · WAL 模式下直接拷 ntp.db 会丢掉还留在 -wal 里的最新数据（静默数据缺失）；
      · 在线备份会自动把 WAL 内容一并写入目标文件，且过程中允许其它连接继续读写。

    Returns:
        {"ok": bool, "path": str, "size": int, "message": str}
    """
    db_path = ns.cfg.get("db_path", "")
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "path": "", "size": 0, "message": "数据库文件不存在"}
    stamp = util_time.fmt_stamp()
    dest = os.path.join(db_backup_dir(), "ntp_%s.db" % stamp)
    # 同一秒内的第二次备份会撞名。**绝不能覆盖已有备份**：db_restore 的第一步就是
    # "给当前库留一份后路"，若它和"待恢复的源备份"落在同一秒，覆盖会把恢复源本身
    # 冲掉 —— 结果是"点了恢复，数据却没变"（更糟的是源备份已被污染）。故加序号避让。
    try:
        if os.path.exists(dest):
            i = 1
            while os.path.exists(os.path.join(db_backup_dir(), "ntp_%s_%d.db" % (stamp, i))):
                i += 1
            dest = os.path.join(db_backup_dir(), "ntp_%s_%d.db" % (stamp, i))
    except Exception as e:
        logging.debug("备份文件名避让检查失败（继续用默认名）: %s", e)
    try:
        src = _open_db(db_path)
        dst = _open_db(dest)
        try:
            with dst:
                src.backup(dst)  # 在线备份：一致快照，含 WAL 中未 checkpoint 的数据
        finally:
            src.close()
            dst.close()
        size = os.path.getsize(dest)
        # 只保留最近 keep 份，超出删最旧（备份目录无限增长会吃满现场磁盘）
        try:
            files = sorted(f for f in os.listdir(db_backup_dir())
                           if f.startswith("ntp_") and f.endswith(".db"))
            while len(files) > max(1, int(keep)):
                os.remove(os.path.join(db_backup_dir(), files.pop(0)))
        except Exception as e:
            logging.warning("清理旧备份失败（不影响本次备份）: %s", e)
        logging.info("数据库已备份: %s（%d 字节）", dest, size)
        return {"ok": True, "path": dest, "size": size, "message": "备份成功"}
    except Exception as e:
        logging.error("数据库备份失败: %s", e)
        return {"ok": False, "path": dest, "size": 0, "message": "备份失败: %s" % e}


def db_backup_list(limit: int = 50) -> list:
    """列出已有备份（按名称倒序即时间倒序），供面板展示与选择恢复。"""
    out = []
    try:
        d = db_backup_dir()
        for name in sorted(os.listdir(d), reverse=True):
            if not (name.startswith("ntp_") and name.endswith(".db")):
                continue
            p = os.path.join(d, name)
            try:
                st = os.stat(p)
            except OSError:
                continue
            out.append({"name": name, "path": p, "size": st.st_size,
                        "mtime": st.st_mtime,
                        "time": util_time.fmt_dt(st.st_mtime)})
            if len(out) >= max(1, int(limit)):
                break
    except Exception as e:
        logging.warning("列出数据库备份失败: %s", e)
    return out


def db_restore(path: str) -> dict:
    """把指定备份恢复为当前数据库（**危险操作**，面板侧须二次确认）。

    实现方式：用 SQLite 在线备份 API 从备份文件 **反向覆盖** 生产库
    （`src.backup(_db)`），而不是简单复制文件。理由：
      · 复制文件会与 flush 线程正在持有的写连接打架（WAL/锁状态不一致，
        轻则报 busy，重则留下半截结构的库）；
      · 反向 backup 是 SQLite 自己保证一致性的写入路径，且能复用现有连接。

    恢复前会自动把"当前库"先备份一份（恢复错了还能退回），因此本操作是
    "可回退的"——这是敢把它做成面板按钮的前提。

    Returns:
        {"ok": bool, "message": str, "pre_backup": str}
    """
    err = _validate_db_file(path)
    if err:
        return {"ok": False, "message": "拒绝恢复：%s" % err, "pre_backup": ""}
    pre = db_backup()  # 先给当前库留一份后路
    pre_path = pre.get("path", "") if pre.get("ok") else ""
    # 防御性断言：恢复前的备份绝不能就是待恢复的源文件本身（否则等于没恢复）。
    # 正常路径下 db_backup 已按序号避让，这里兜住任何未来的实现变更。
    if pre_path and os.path.abspath(pre_path) == os.path.abspath(path):
        return {"ok": False, "message": "拒绝恢复：恢复前备份与恢复源同名，可能覆盖源备份",
                "pre_backup": ""}
    try:
        with _db_lock:  # 与 flush 线程串行，避免写入与恢复交叠
            if _db is None:
                # 写连接尚未建立（例如早期启动阶段）：退回文件替换并顺带清掉 WAL 残留，
                # 否则旧的 -wal 内容会在下次打开时"复活"覆盖刚恢复的数据。
                shutil.copy2(path, ns.cfg["db_path"])
                for suffix in ("-wal", "-shm"):
                    side = ns.cfg["db_path"] + suffix
                    if os.path.exists(side):
                        try:
                            os.remove(side)
                        except OSError:
                            pass
            else:
                src = _open_db(path)
                try:
                    with _db:
                        src.backup(_db)
                finally:
                    src.close()
        logging.warning("数据库已从备份恢复: %s（恢复前的库已备份为 %s）", path, pre_path or "—")
        return {"ok": True, "message": "恢复成功（已自动备份恢复前的库）", "pre_backup": pre_path}
    except Exception as e:
        logging.error("数据库恢复失败: %s", e)
        return {"ok": False, "message": "恢复失败: %s" % e, "pre_backup": pre_path}


def db_vacuum() -> dict:
    """压缩数据库（VACUUM）：回收删除记录后留下的空洞，减小文件体积。

    为什么要提供：`prune_old_logs` 只是 DELETE 行，SQLite 不会自动把磁盘还回来。
    长期运行后库文件会远大于实际数据量（现场见过 200MB 的库实际只有 12MB 数据）。
    VACUUM 会重建整库文件，需要临时两倍磁盘空间，因此现场应在磁盘有余量时做。

    Returns:
        {"ok": bool, "before": int, "after": int, "saved": int, "message": str}
    """
    db_path = ns.cfg.get("db_path", "")
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "before": 0, "after": 0, "saved": 0, "message": "数据库文件不存在"}
    before = os.path.getsize(db_path)
    try:
        with _db_lock:  # VACUUM 需要短暂独占，与写入串行
            # isolation_level=None（自动提交）：VACUUM 不允许在事务内执行
            c = _open_db(db_path, isolation_level=None)
            try:
                c.execute("PRAGMA busy_timeout = 10000")  # 给足等待时间，避免现场因繁忙直接失败
                c.execute("VACUUM")
            finally:
                c.close()
        after = os.path.getsize(db_path)
        saved = max(0, before - after)
        logging.info("数据库压缩完成：%d -> %d 字节（回收 %d 字节）", before, after, saved)
        return {"ok": True, "before": before, "after": after, "saved": saved,
                "message": "压缩完成"}
    except Exception as e:
        logging.error("数据库压缩失败: %s", e)
        return {"ok": False, "before": before, "after": before, "saved": 0,
                "message": "压缩失败: %s" % e}


def db_info() -> dict:
    """数据库概况（路径/大小/各表行数/最近备份），供面板展示。

    v1.5.0 起为「存储治理」页补齐了三类量化字段 —— 原实现只给行数，
    行数说明不了"空间被谁占了"（一张 2 行的表可能比 200 万行的表还大）：
      · tables_bytes  —— 各表占用字节（SQLite 内部 dbstat 虚拟表，精确而非估算）
      · tables_range  —— 各表最早/最晚记录时间（判断"保留期到底在清哪张表"）
      · freelist      —— 已删除但未归还的空洞页数（VACUUM 能回收多少的直接依据）
    """
    db_path = ns.cfg.get("db_path", "")
    size = os.path.getsize(db_path) if db_path and os.path.exists(db_path) else 0
    wal_size = 0
    if db_path:
        for suffix in ("-wal", "-shm"):
            p = db_path + suffix
            if os.path.exists(p):
                wal_size += os.path.getsize(p)
    tables = {}
    try:
        with _db_conn() as c:
            names = [r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for n in names:
                try:
                    tables[n] = c.execute("SELECT COUNT(*) FROM %s" % n).fetchone()[0]
                except Exception:
                    tables[n] = None
    except Exception as e:
        logging.debug("读取数据库概况失败: %s", e)
    backups = db_backup_list(limit=5)
    info = {"path": db_path, "size": size, "wal_size": wal_size, "tables": tables,
            "backup_count": len(db_backup_list(limit=1000)),
            "latest_backup": backups[0] if backups else None,
            "backup_dir": db_backup_dir()}
    info.update(_db_governance_stats(db_path, tables))
    return info


# 各表的时间列名映射 —— 用于"最早/最晚记录"。
# 为什么不自动探测：SQLite 没有通用的"时间列"概念，靠列名猜会猜错
# （requests.ts 是 REAL 时间戳，clients.first_seen 也是，但 users.created_at 的语义不同）。
# 显式列出来，新增表时忘记登记也不会出错，只是该表不显示时间范围。
_TABLE_TIME_COL = {
    "requests": "ts",
    "modbus_requests": "ts",
    "offset_history": "ts",
    "client_sync_audit": "ts",
    "alarm_events": "ts",
    "clients": "last_seen",
    "managed_clients": "last_seen",
    "users": "created_at",
    "api_tokens": "created_at",
}


def _db_governance_stats(db_path: str, tables: dict) -> dict:
    """采集存储治理页需要的量化数据（各表字节/时间范围、页统计、WAL 大小）。

    单独成一个函数而不是塞进 db_info：这些查询里有几条会失败得很"正常"
    （dbstat 虚拟表在部分编译选项下不可用、某些表可能不存在），
    失败必须退化成"这一项没有"，而不是把整个 db_info 拖崩 —— db_info 是
    面板首屏要用的接口，不能因为治理页的一个附加项而整页报错。
    """
    out = {"tables_bytes": {}, "tables_range": {}, "page": {},
           "index_bytes": 0, "index_count": 0, "other_bytes": 0}
    try:
        with _db_conn() as c:
            # ---- 页统计：freelist（已删页）+ page_size/page_count ----
            try:
                page_size = c.execute("PRAGMA page_size").fetchone()[0]
                page_count = c.execute("PRAGMA page_count").fetchone()[0]
                freelist = c.execute("PRAGMA freelist_count").fetchone()[0]
                out["page"] = {
                    "page_size": page_size,
                    "page_count": page_count,
                    "freelist_count": freelist,
                    # 空洞占用字节 = 空闲页 × 页大小，是"VACUUM 预计能回收多少"的直接依据
                    "freelist_bytes": (page_size or 0) * (freelist or 0),
                }
            except Exception as e:
                logging.debug("读取页统计失败: %s", e)

            # ---- 各表占用字节：优先 dbstat（精确），不可用则退化为按行数估算 ----
            # 为什么要退化：dbstat 在部分 SQLite 编译配置下未启用，
            # 现场机器的 SQLite 版本不受控，硬依赖它会让整个页面缺一块数据。
            #
            # ⚠ dbstat 的结果是"库内全部对象"：既含索引（idx_req_ts 之类），
            #   也含 schema 页（sqlite_schema）。若原样塞进 tables_bytes，
            #   字段名承诺的"各表"就成了谎话 —— 任何遍历它的界面都会列出一批并不存在的"表"。
            #   故这里按 sqlite_master 的登记做三分桶，并**全部报出来**（不静默丢弃）：
            #     tables_bytes 各表（含 sqlite_ 内部表，行数在面板上仍看得到）
            #     index_bytes  索引合计（索引膨胀是真实的治理问题：本项目在 requests /
            #                  modbus_requests / client_sync_audit 上各有 2~3 个索引）
            #     other_bytes  schema 等系统页
            #   三者相加即库内页分配总量，界面上"下表占比之和 = 100%"才成立。
            try:
                tbl_names = set((tables or {}).keys())
                idx_names = {r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
                rows = c.execute(
                    "SELECT name, SUM(pgsize) FROM dbstat GROUP BY name").fetchall()
                tb, idx_b, other_b = {}, 0, 0
                for n, sz in rows:
                    sz = int(sz or 0)
                    if n in tbl_names:
                        tb[n] = sz
                    elif n in idx_names or str(n).startswith("idx_"):
                        idx_b += sz
                    else:                       # schema 页等
                        other_b += sz
                out["tables_bytes"] = tb
                out["index_bytes"] = idx_b
                out["index_count"] = len(idx_names)
                out["other_bytes"] = other_b
                out["bytes_source"] = "dbstat"          # 精确来源，面板据此决定是否标注"估算"
            except Exception:  # 预期：dbstat 未启用（非错误，走下面的估算分支）
                out["bytes_source"] = "estimated"

            if out["bytes_source"] == "estimated":
                # 估算：SQLite B 树页承载的数据量约等于 页大小 - 页头开销，
                # 这里用 (page_size - 100) 做粗略单行上限，只为给出量级参考。
                # 明确标注成"估算"而不是假装精确 —— 治理页上"看着精确的错数字"
                # 比"明说是估算"危害大得多。
                # 内部表（sqlite_sequence 等）同样计入，与 dbstat 分支保持同一集合 ——
                # 两个分支的差异只允许出现在"数字精度"上，不允许出现在"列出哪些表"上，
                # 否则同一界面在不同机器上会多出/少掉整行，是最难解释的一类问题。
                ps = int(out["page"].get("page_size") or 4096)
                for n, cnt in (tables or {}).items():
                    if isinstance(cnt, int):
                        out["tables_bytes"][n] = max(0, cnt) * (ps - 100)

            # ---- 各表时间范围 ----
            for n, col in _TABLE_TIME_COL.items():
                if n not in (tables or {}) and n not in out["tables_bytes"]:
                    continue
                try:
                    lo, hi = c.execute(
                        "SELECT MIN(%s), MAX(%s) FROM %s" % (col, col, n)).fetchone()
                    if lo is None and hi is None:
                        continue
                    out["tables_range"][n] = {
                        "column": col,
                        "oldest": util_time.fmt_dt_min(float(lo)) if lo else "",
                        "newest": util_time.fmt_dt_min(float(hi)) if hi else "",
                        "age_days": round((time.time() - float(lo)) / 86400.0, 1) if lo else None,
                    }
                except Exception as e:
                    logging.debug("读取表 %s 时间范围失败: %s", n, e)
    except Exception as e:
        logging.debug("采集存储治理统计失败: %s", e)
        out["error"] = str(e)
    # 保留策略回显：面板要显示"当前按什么在清"，避免用户对着旧界面猜
    out["retention"] = {
        "log_retention_days": int(ns.cfg.get("log_retention_days", 30) or 0),
        "max_log_rows": int(ns.cfg.get("max_log_rows", 0) or 0),
    }
    return out


def db_maintenance(action: str) -> dict:
    """存储治理页的运维动作统一入口（白名单式，避免前端传任意动作）。

    支持的动作：
        vacuum      —— 重建库文件、回收空洞（需要临时两倍磁盘空间）
        checkpoint  —— 把 WAL 内容合并回主库（WAL 涨到几百 MB 时做一次）
        prune       —— 按保留期清理 requests / modbus_requests / alarm_events
        clear       —— 清空历史数据表（requests / modbus_requests / alarm_events /
                       client_sync_audit / offset_history），保留账号/客户端/策略等配置类表
        backup      —— 立即做一次在线备份

    为什么做成一个入口而不是四个路由：四个动作的前置检查（库在不在、是否被锁）
    与返回结构完全同构，分成四个路由会让前端复制四遍错误处理，
    将来加第五个动作又要再复制一遍。白名单保证前端无法触发未预期的操作。
    """
    action = (action or "").strip().lower()
    if action == "vacuum":
        return db_vacuum()
    if action == "checkpoint":
        return _wal_checkpoint()
    if action == "prune":
        removed = {"requests": 0, "modbus_requests": 0, "alarm_events": 0}
        days = int(ns.cfg.get("log_retention_days", 30) or 0)
        if days <= 0:
            return {"ok": False, "action": action,
                    "message": "保留天数为 0（永不清理），无需清理"}
        cutoff = time.time() - days * 86400
        try:
            with _db_lock:
                for tbl in ("requests", "modbus_requests", "alarm_events"):
                    cur = _db.execute("DELETE FROM %s WHERE ts < ?" % tbl, (cutoff,))
                    removed[tbl] = cur.rowcount
                _db.commit()
            total = sum(removed.values())
            logging.info("手动清理完成：%s（保留 %d 天）", removed, days)
            return {"ok": True, "action": action, "removed": removed, "total": total,
                    "message": "已清理 %d 条超期记录（保留 %d 天）" % (total, days)}
        except Exception as e:
            logging.error("手动清理失败: %s", e)
            return {"ok": False, "action": action, "message": "清理失败: %s" % e}
    if action == "clear":
        # 清空白名单**刻意只含历史数据表**：users / api_tokens / user_totp（账号与令牌）、
        # clients / managed_clients / client_policy（客户端与访问策略）一律不碰，
        # 否则一次误点就会把人锁在面板外、或把现场的设备登记全部抹掉。
        tables = ("requests", "modbus_requests", "alarm_events",
                  "client_sync_audit", "offset_history")
        removed = {}
        try:
            with _db_lock:
                for tbl in tables:
                    cur = _db.execute("DELETE FROM %s" % tbl)  # 表名来自上方常量，非用户输入
                    removed[tbl] = cur.rowcount
                _db.commit()
            total = sum(removed.values())
            logging.warning("手动清空历史数据表：%s", removed)
            return {"ok": True, "action": action, "removed": removed, "total": total,
                    "message": "已清空 %d 条历史记录" % total}
        except Exception as e:
            logging.error("清空历史数据表失败: %s", e)
            return {"ok": False, "action": action, "message": "清空失败: %s" % e}
    if action == "backup":
        res = db_backup()
        res["action"] = action
        return res
    return {"ok": False, "action": action,
            "message": "未知动作：%s（支持 vacuum / checkpoint / prune / clear / backup）" % action}


def _wal_checkpoint() -> dict:
    """把 WAL 文件里已提交的内容合并回主库，并尽量截断 WAL 文件。

    为什么需要它：WAL 模式下写入先进 -wal 文件，默认会在"最后一个读者离开"时
    自动 checkpoint，但本项目是长期驻留的服务进程 + 面板查询，读者几乎从不归零，
    于是 WAL 会一直涨（现场见过 300MB 的 -wal）。手动 checkpoint 是标准处理手段。
    """
    db_path = ns.cfg.get("db_path", "")
    if not db_path or not os.path.exists(db_path):
        return {"ok": False, "action": "checkpoint", "message": "数据库文件不存在"}
    before = 0
    for suffix in ("-wal", ""):
        p = db_path + suffix
        if suffix and os.path.exists(p):
            before = os.path.getsize(p)
    try:
        with _db_lock:
            with _db_conn() as c:
                # TRUNCATE：做完 checkpoint 后把 WAL 文件截断到 0 字节。
                # 用 PASSIVE 会"做了但文件不缩小"，运维看到体积没变会以为没生效。
                row = c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        after = os.path.getsize(db_path + "-wal") if os.path.exists(db_path + "-wal") else 0
        logging.info("WAL checkpoint 完成：%s -> %s 字节（%s）", before, after, row)
        return {"ok": True, "action": "checkpoint", "before": before, "after": after,
                "saved": max(0, before - after), "message": "WAL 已合并并截断"}
    except Exception as e:
        logging.error("WAL checkpoint 失败: %s", e)
        return {"ok": False, "action": "checkpoint", "message": "checkpoint 失败: %s" % e}
