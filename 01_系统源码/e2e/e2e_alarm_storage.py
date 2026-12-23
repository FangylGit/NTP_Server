# -*- coding: utf-8 -*-
"""告警中心 + 存储与数据治理 端到端验证（v1.5.0 · 功能迭代① 运维可见性）。

为什么必须真起实例跑一遍（单测盖不住的部分）：
  单测直接调 storage.api_alarm_query()，验证的是"函数在给定数据上算得对"；
  而本页真正的风险在**链路两侧**：
    · 告警是**异步**产生的（同步循环里连续失败 N 次才触发），落库发生在
      alarm.trigger_alarm 的中段，中间任何一段改了顺序/加了 early return，
      单测都不会响 —— 因为它自己造数据绕过了整条链路；
    · 恢复是**另一个异步时机**（同步成功后 clear_alarm），且必须与触发配对成闭环；
    · 路由角色、CSV 响应头、面板是否真的把新页面下发下去，都只有真实 HTTP 才看得到。

跑法：
    cd 代码 && python e2e/e2e_alarm_storage.py

形态说明：**只跑源码模式**。本轮改的是尚未发版的源码，release/ 下最新交付包
（1.4.x）里**没有**告警中心代码 —— 拿它跑 exe 模式会得到"接口 404"的假失败，
或者反过来若把断言放宽就会变成"用旧代码验证新功能"的假绿。
严格按项目纪律：**发版 1.5.0 之后必须补跑 exe 形态**（届时给本脚本加 E2E_EXE=1 分支）。

安全：clock_source=local + --test（内部把 clock_step_threshold 设为 1e9），
全程**绝不校正本机时钟**；log_dir / db_path 都指向 build/ 下的临时目录。
"""
import http.cookiejar
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：check/jget/jpost/login/wait_for/do_http 单一真源（脚本只保留一行 shim）

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CODE = os.path.join(ROOT, "01_系统源码")
E2E_DIR = os.path.join(ROOT, "build", "_e2e_alarm")
PY = sys.executable

HTTP_PORT = 28107
NTP_PORT = 19147
UPSTREAM_PORT = 19148          # 本地可控上游（黑洞 / 应答 两种模式切换）
BASE = "http://127.0.0.1:%d" % HTTP_PORT
ADMIN_PW = "E2eTest_2026"
VIEWER_PW = "E2eViewer_2026"
NTP_EPOCH = 2208988800

PASS, FAIL = [], []


def check(name, ok, detail=""):
    return _common.check(name, ok, detail, (PASS, FAIL))


# ====================== 本地可控上游 ======================
# 为什么要"可控"而不是"死地址 + 换地址"：
#   触发告警需要一个"报文送达但永不应答"的对端（死端口的 ICMP 不可达会让
#   connected UDP 报 ECONNRESET，错误类型与"超时"不同，容易把失败原因测偏）；
#   恢复告警又需要同一端口立刻变成"正常应答"。
#   同一个 socket 上切模式，端口不变，NTP 端不需要重新解析上游地址。
_mode = "blackhole"
_stop = threading.Event()


def set_upstream_mode(m):
    """切换上游行为：blackhole（收下即丢）/ reply（正常应答）。

    用模块级变量 + 函数而不是直接赋值：脚本里多处要切模式，
    直接赋值容易写成"在 main 里建了个同名局部变量"，于是线程读的仍是旧值 ——
    表现是"切了模式但告警不恢复"，且完全不报错。
    """
    global _mode
    _mode = m


def upstream_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", UPSTREAM_PORT))
    srv.settimeout(0.5)
    while not _stop.is_set():
        try:
            data, addr = srv.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        if _mode == "blackhole":
            continue                    # 收下就丢：对端必然超时
        if len(data) < 48:
            continue
        now = time.time() + 0.0003      # 故意留 ~0.3ms 偏差：面板显示 0.00 会像"字段没接上"
        sec = int(now)
        frac = int((now - sec) * 2 ** 32)
        pkt = bytearray(48)
        pkt[0] = (0 << 6) | (3 << 3) | 4  # LI=0 VN=3 Mode=4(server)
        pkt[1] = 2                        # stratum 2
        pkt[2] = 6                        # poll
        pkt[3] = 0xEC                     # precision -20
        pkt[12:16] = b"GPS "
        rs, rf = int(now - 1.0), 0
        struct.pack_into("!II", pkt, 16, (rs + NTP_EPOCH) & 0xFFFFFFFF, rf)
        pkt[24:32] = data[40:48]           # originate = 请求的 transmit
        struct.pack_into("!II", pkt, 32, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        struct.pack_into("!II", pkt, 40, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        try:
            srv.sendto(bytes(pkt), addr)
        except OSError:
            pass
    srv.close()


def do_http(method, path, opener, data=None, ctype=None, timeout=8):
    # 本脚本历史约定 do_http 返回 2 元组 (status, body)；_common 统一返回 3 元组，这里适配
    st, body, _ = _common.do_http(method, path, opener, BASE, data, ctype, timeout)
    return st, body


def jget(opener, path):
    return _common.jget(opener, path, BASE)


def jpost(opener, path, params):
    return _common.jpost(opener, path, params, BASE)


def login(user, pw):
    return _common.login(BASE, user, pw)


def wait_for(pred, timeout, interval=1.0, desc=""):
    """轮询直到 pred() 为真；返回 (是否成功, 最后一次的返回值)。"""
    return _common.wait_for(pred, timeout, interval, desc)


# ====================== 环境准备 ======================
def prepare():
    if os.path.isdir(E2E_DIR):
        shutil.rmtree(E2E_DIR, ignore_errors=True)
    os.makedirs(E2E_DIR)
    log_dir = os.path.join(E2E_DIR, "logs")
    os.makedirs(log_dir, exist_ok=True)
    cfg = os.path.join(E2E_DIR, "config.ini")
    with open(cfg, "w", encoding="utf-8", newline="\n") as f:
        f.write("""[server]
ntp_port = {ntp}
http_port = {http}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = local
upstream_servers = 127.0.0.1:{up}

[sync]
clock_source = local
upstream_servers = 127.0.0.1:{up}
sync_interval = 4
sync_samples = 1
sync_timeout = 1.2
max_accept_offset = 1.0
holdover_enabled = false
tamper_check_enabled = false
clock_slew_enabled = true

[storage]
log_dir = {logs}
db_path = {db}
log_retention_days = 30
max_log_rows = 0

[logging]
log_level = INFO
log_eventlog = false

[alarm]
sync_fail_threshold = 2
offset_threshold_ms = 0
# [alarm] 段 INI 键不带 alarm_ 前缀（见 config.py 映射）；写成 alarm_file 会被忽略
# 并回退到默认 logs/alarm.log，把测试告警写进生产日志。
file = {alarm}
webhook =
dedup_minutes = 0

[auth]
admin_user = admin
admin_password = {pw}

[client_mgmt]
enabled = true
psk =
""".format(ntp=NTP_PORT, http=HTTP_PORT, up=UPSTREAM_PORT, logs=log_dir,
           db=os.path.join(log_dir, "ntp_stats.db"),
           alarm=os.path.join(log_dir, "alarm.log"), pw=ADMIN_PW))
    return cfg


def start_server(cfg):
    proc = subprocess.Popen(
        [PY, "-u", os.path.join(CODE, "ntp_server.py"), "--test", "--no-license-check",
         "--config", cfg, "--http-port", str(HTTP_PORT), "--ntp-port", str(NTP_PORT)],
        cwd=CODE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return proc


def stop_server(proc):
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


# ====================== 主流程 ======================
def main():
    cfg = prepare()
    th = threading.Thread(target=upstream_server, daemon=True)
    th.start()

    proc = start_server(cfg)
    try:
        # ---- 等端口起来（401 也算"在线"，见技能第十一节误判 1）----
        probe = urllib.request.build_opener()
        ok, _ = wait_for(lambda: True if _port_ok(probe) else False, 25, 0.6)
        if not check("服务已启动", ok, "HTTP 端口未就绪"):
            return

        op, st, d = login("admin", ADMIN_PW)
        check("管理员登录", st == 200 and d.get("ok") is not False, "status=%s %s" % (st, d))
        if st != 200:
            return

        # ================= 一、真实链路产生告警并落库 =================
        print("\n一、触发链路：上游不可达 → 告警落库")
        set_upstream_mode("blackhole")   # 上游收下即丢 → 同步必然超时

        def _has_trigger():
            st, r = jget(op, "/api/alarms?limit=50")
            ev = r.get("events") or []
            return ev if any(e.get("kind") == "trigger" for e in ev) else None

        got, ev = wait_for(_has_trigger, 45, 1.0)
        check("同步失败告警已落库（真实链路）", bool(got),
              "45 秒内未见 trigger 事件（sync_fail_threshold=2 / interval=4s）")
        if not got:
            return

        st, r = jget(op, "/api/alarms?limit=50")
        trig = [e for e in r["events"] if e["kind"] == "trigger"]
        title = trig[0]["title"]
        check("落库事件字段完整", all(trig[0].get(k) for k in ("iso", "level", "title", "message")),
              str(trig[0]))
        check("未恢复清单包含该告警", any(u["title"] == title for u in r["unresolved"]),
              "unresolved=%s" % [u["title"] for u in r["unresolved"]])
        un = [u for u in r["unresolved"] if u["title"] == title][0]
        check("未恢复项带起始时刻与持续时长", bool(un["since_iso"]) and un["duration_seconds"] >= 0,
              "%s / %s" % (un["since_iso"], un["duration_text"]))
        check("未恢复项次数只数触发行", un["count"] == len(trig),
              "count=%s, trigger 行数=%s" % (un["count"], len(trig)))

        # 与内存态接口交叉校验：两个数据源各说各话是最容易骗过自己的地方
        st, stats = jget(op, "/api/alarm-stats")
        act = [a["title"] for a in (stats.get("active") or [])]
        check("内存态与落库态对同一告警的判断一致", title in act,
              "内存 active=%s" % act)
        # 内存态只登记"条件态"告警；落库推导必须用同一把尺子，否则 INFO 级事件
        # （如同一客户端接入）会永久挂在未恢复清单里，而内存态说没有。
        check("未恢复清单不含 INFO 级事件",
              all(str(u.get("level", "")).upper() != "INFO" for u in r["unresolved"]),
              "unresolved 级别=%s" % [(u["title"], u["level"]) for u in r["unresolved"]])
        check("内存态登记的告警都在落库未恢复清单里",
              set(act) <= {u["title"] for u in r["unresolved"]},
              "内存 %s 未落库 %s" % (act, [u["title"] for u in r["unresolved"]]))

        # state 筛选按**标题当前状态**判定（不是"该行是触发还是恢复"）：
        #   未恢复 → 该标题的最新事件是触发；已恢复 → 最新事件是恢复。
        # 因此 state=closed 会把该标题的**触发行也一并带出**，这是刻意的 ——
        # 复盘一次已恢复的故障，必须能看到"什么时候坏的、坏了多久、什么时候好的"。
        # 断言按标题集合写，不按"行是否 cleared"写（后者会把正确行为判成失败，
        # 本脚本第一版就是这么写错的，由 E2E 自己抓出来）。
        st, ropen = jget(op, "/api/alarms?state=open&limit=200")
        st, rall = jget(op, "/api/alarms?limit=2000")
        open_titles = {u["title"] for u in rall["unresolved"]}
        check("state=open 只返回当前未恢复的标题",
              bool(ropen["events"]) and {e["title"] for e in ropen["events"]} <= open_titles,
              "open 标题=%s, 未恢复清单=%s" % ({e["title"] for e in ropen["events"]}, open_titles))

        # ================= 二、CSV 导出与筛选一致 =================
        print("\n二、CSV 导出：BOM / 表头 / 与筛选一致")
        st, raw = do_http("GET", "/api/alarms/export?state=open", op)
        text = raw.decode("utf-8-sig")
        lines = [l for l in text.splitlines() if l.strip()]
        check("导出返回 CSV 并带 UTF-8 BOM", raw[:3] == b"\xef\xbb\xbf", repr(raw[:6]))
        check("导出表头为中文六列", lines and lines[0] == "时间,级别,类型,告警标题,内容,持续时长",
              lines[0] if lines else "(空)")
        # 导出条数必须与同条件查询的总数一致 —— 否则就是"界面看到的和导出的不是一回事"
        st, same = jget(op, "/api/alarms?state=open&limit=2000")
        check("导出行数 == 同条件查询 total", len(lines) - 1 == same["total"],
              "导出行=%d, total=%d" % (len(lines) - 1, same["total"]))
        check("导出内容按筛选过滤（只含触发类型）", "恢复" not in "\n".join(lines[1:]),
              "导出里出现了恢复行")

        # ================= 三、恢复闭环 =================
        print("\n三、恢复闭环：上游恢复 → 补记 recovery → 清单清空")
        set_upstream_mode("reply")

        def _cleared():
            st, r2 = jget(op, "/api/alarms?limit=50")
            titles = [u["title"] for u in r2["unresolved"]]
            return True if title not in titles else None

        got2, _ = wait_for(_cleared, 45, 1.0)
        check("上游恢复后该告警从未恢复清单中移除", bool(got2), "45 秒内仍显示未恢复")

        st, r3 = jget(op, "/api/alarms?limit=50")
        rec = [e for e in r3["events"] if e["kind"] == "recovery" and e["title"] == title]
        check("已补记恢复事件（故障闭环）", bool(rec), "未见 recovery 行")
        if rec:
            check("恢复行带持续时长", rec[0]["duration"] is not None and rec[0]["duration"] > 0,
                  "duration=%s" % rec[0]["duration"])
        st, rclosed = jget(op, "/api/alarms?state=closed&limit=200")
        st, rnow = jget(op, "/api/alarms?limit=2000")
        now_open = {u["title"] for u in rnow["unresolved"]}   # 恢复后重新取，别用第一节那份旧值
        closed_titles = {e["title"] for e in rclosed["events"]}
        check("state=closed 只返回当前已恢复的标题",
              bool(rclosed["events"]) and title in closed_titles and not (closed_titles & now_open),
              "closed 标题=%s, 仍未恢复=%s" % (closed_titles, now_open))
        check("state=closed 带出该标题的完整经过（触发 + 恢复）",
              sorted(e["kind"] for e in rclosed["events"] if e["title"] == title)
              == ["recovery", "trigger"],
              "kind=%s" % [e["kind"] for e in rclosed["events"] if e["title"] == title])

        # ================= 四、存储治理接口 =================
        print("\n四、存储与数据治理")
        st, info = jget(op, "/api/db/info")
        check("读取数据库概况", st == 200 and bool(info.get("path")), "status=%s" % st)
        check("含治理字段 tables_bytes", bool(info.get("tables_bytes")),
              "bytes_source=%s" % info.get("bytes_source"))
        check("bytes_source 取值合法", info.get("bytes_source") in ("dbstat", "estimated"),
              str(info.get("bytes_source")))
        page = info.get("page") or {}
        check("页统计可用", page.get("page_size", 0) > 0 and page.get("page_count", 0) > 0,
              str(page))
        check("含告警表时间范围", "alarm_events" in (info.get("tables_range") or {}),
              "tables_range keys=%s" % list((info.get("tables_range") or {}).keys()))
        # dbstat 的结果同时包含索引对象，tables_bytes 必须只留真表；
        # 若混入 idx_*，任何遍历该字段的界面都会显示一批不存在的"表"。
        check("tables_bytes 不含索引对象",
              not any(str(k).startswith("idx_") for k in (info.get("tables_bytes") or {})),
              "混入：%s" % [k for k in (info.get("tables_bytes") or {}) if str(k).startswith("idx_")])
        check("含保留策略回显", "log_retention_days" in (info.get("retention") or {}),
              str(info.get("retention")))

        size_before = info.get("size") or 0

        st, r = jpost(op, "/api/db/maintenance", {"action": "checkpoint"})
        check("维护动作 checkpoint 执行成功", r.get("ok") is True, str(r))

        st, r = jpost(op, "/api/db/maintenance", {"action": "backup"})
        check("维护动作 backup 执行成功", r.get("ok") is True, str(r))
        st, bk = jget(op, "/api/db/backups")
        check("备份列表可读且非空", bool((bk or {}).get("backups")), str((bk or {}).get("backups"))[:120])

        st, r = jpost(op, "/api/db/maintenance", {"action": "prune"})
        check("维护动作 prune 执行成功", r.get("ok") is True, str(r))
        check("prune 返回各表删除条数", isinstance(r.get("removed"), dict), str(r.get("removed")))

        st, r = jpost(op, "/api/db/maintenance", {"action": "vacuum"})
        check("维护动作 vacuum 执行成功", r.get("ok") is True, str(r))
        check("vacuum 返回体积前后对比", "before" in r and "after" in r,
              "before=%s after=%s" % (r.get("before"), r.get("after")))

        st, r = jpost(op, "/api/db/maintenance", {"action": "drop_everything"})
        check("未登记动作被拒（白名单生效）", st == 400 and r.get("ok") is False,
              "status=%s %s" % (st, r))

        # 审计：运维动作必须留痕，否则事后无法回答"谁在什么时候压缩了库"
        st, audit = jget(op, "/api/audit?limit=300")
        blob = json.dumps(audit, ensure_ascii=False)
        for label, act in (("数据库压缩", "vacuum"), ("数据库备份", "backup"),
                           ("WAL 合并", "checkpoint"), ("数据清理", "prune")):
            check("维护动作写审计：%s" % label, label in blob, "")

        # ================= 五、角色关卡 =================
        print("\n五、角色关卡（viewer 不得导出 / 维护）")
        st, r = jpost(op, "/api/users", {"action": "create", "username": "e2e_viewer",
                                        "password": VIEWER_PW, "role": "viewer"})
        check("创建只读账号", r.get("ok") is True, str(r))
        vop, vst, vd = login("e2e_viewer", VIEWER_PW)
        check("只读账号登录", vst == 200, "status=%s %s" % (vst, vd))
        if vst == 200:
            st, _ = jget(vop, "/api/alarms?limit=1")
            check("viewer 可查告警（GET /api/alarms）", st == 200, "status=%s" % st)
            st, _ = jget(vop, "/api/db/info")
            check("viewer 可看存储概况", st == 200, "status=%s" % st)
            st, _ = do_http("GET", "/api/alarms/export", vop)
            check("viewer 导出被拒 403", st == 403, "status=%s" % st)
            st, _ = jpost(vop, "/api/db/maintenance", {"action": "vacuum"})
            check("viewer 执行维护动作被拒 403", st == 403, "status=%s" % st)

        # ================= 六、未登录拦截 =================
        anon = urllib.request.build_opener()
        st, _ = do_http("GET", "/api/alarms", anon)
        check("未登录查告警被拒", st == 401, "status=%s" % st)

        # ================= 七、面板下发 =================
        print("\n六、面板把新页面下发下去")
        st, html = do_http("GET", "/", op)
        page = html.decode("utf-8", "replace")
        for marker, desc in (('data-tab="alarms"', "侧栏入口：告警中心"),
                             ('id="panel-alarms"', "页面容器：告警中心"),
                             ('data-tab="storage"', "侧栏入口：存储治理"),
                             ('id="panel-storage"', "页面容器：存储治理"),
                             ("async function loadAlarms", "告警查询逻辑"),
                             ("function dbAction", "维护动作逻辑"),
                             ("navAlCount", "侧栏未恢复徽标")):
            check("面板含 %s" % desc, marker in page, marker)
    finally:
        _stop.set()
        stop_server(proc)

    print("\n" + "=" * 62)
    print("通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  FAIL: %s" % f)
    return 1 if FAIL else 0


def _port_ok(opener):
    """端口探测：401 也代表服务在线（所有 /api 都在鉴权门后）。"""
    try:
        with opener.open(BASE + "/api/status", timeout=3) as r:
            return r.status in (200, 401)
    except urllib.error.HTTPError as e:
        return e.code in (200, 401)
    except Exception:
        return False


if __name__ == "__main__":
    sys.exit(main())
