# -*- coding: utf-8 -*-
"""网络结构面板端到端验证（基于正式发布 exe v1.2.4）。

起一个隔离临时实例，登录后验证：
1. /api/topology 返回 upstreams / self / clients / client_timeout 四层；
2. 客户端按 IP 数值升序、备注透传；
3. 上游「立即请求」路由返回 ok 并调度探测；
4. 客户端备注写回路由后，再次读取已持久化。
"""
import os
import sys
import time
import json
import socket
import shutil
import sqlite3
import subprocess
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：post_json / jget 等 HTTP 助手单一真源
import http.cookiejar

# 清掉可能残留的实例，避免端口/E2E 目录冲突
subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _latest_release_exe(root):
    """自动定位 release 下版本号最大的 ntp_server.exe。

    历史缺陷：EXE 路径曾硬编码为 1.2.4，升版后 E2E 仍在静默验证旧包，
    新功能（如 v1.2.6 图形化拓扑）看上去"通过"实际从未被测到。
    这里按语义化版本号排序取最新，避免每次发版都要改脚本。
    """
    rel = os.path.join(root, "02_win系统程序", "发布包")
    best, best_ver = None, None
    for name in os.listdir(rel):
        if not name.startswith("NTP_Server_"):
            continue
        ver = name[len("NTP_Server_"):]
        parts = ver.split(".")
        if not all(p.isdigit() for p in parts):
            continue
        key = tuple(int(p) for p in parts)
        if best_ver is None or key > best_ver:
            cand = os.path.join(rel, name, "客户端文件", "ntp_server.exe")
            if os.path.exists(cand):
                best, best_ver = cand, key
    if best is None:
        raise RuntimeError("release 目录下未找到任何 NTP_Server_*\\客户端文件\\ntp_server.exe")
    return best


EXE = _latest_release_exe(ROOT)
SRC = os.path.join(ROOT, "01_系统源码", "ntp_server.py")
PY = sys.executable  # 使用当前解释器（须为含依赖的 32 位 Python）
RUN_SRC = os.environ.get("E2E_SRC") == "1"  # 置 1 则用源码验证（免去重新打包）
E2E_DIR = os.path.join(ROOT, r"build\_e2e_topo")
LOGDIR = os.path.join(E2E_DIR, "logs")
CFG = os.path.join(E2E_DIR, "config.ini")
DB = os.path.join(LOGDIR, "ntp_stats.db")
PORT = 28096
NTP = 19125
BASE = f"http://127.0.0.1:{PORT}"
PW = "E2eTest_2026"

os.makedirs(LOGDIR, exist_ok=True)
if not RUN_SRC:
    shutil.copy(EXE, os.path.join(E2E_DIR, "ntp_server.exe"))

# 临时配置（绝对路径 + 非默认密码 + local 时钟不改动测试机时间）
with open(CFG, "w", encoding="utf-8") as f:
    f.write(f"""[server]
ntp_port = {NTP}
http_port = {PORT}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = local
upstream_servers = 127.0.0.1:{NTP},127.0.0.1:19124

[sync]
clock_source = local
upstream_servers = 127.0.0.1:{NTP},127.0.0.1:19124
sync_interval = 12
sync_samples = 2
sync_timeout = 1.5
holdover_enabled = false
tamper_check_enabled = false

[storage]
log_dir = {LOGDIR}
db_path = {DB}

[logging]
log_level = INFO
log_eventlog = false

[alarm]
sync_fail_threshold = 0
offset_threshold_ms = 0

[auth]
admin_user = admin
admin_password = {PW}
""")

# 预置客户端（模拟曾向本机请求过 NTP 的设备）
conn = sqlite3.connect(DB)
conn.execute("""CREATE TABLE IF NOT EXISTS clients (
    ip TEXT PRIMARY KEY, first_seen REAL, last_seen REAL,
    prev_seen REAL, request_count INTEGER DEFAULT 0, note TEXT)""")
now = time.time()
seed = [("10.0.0.5", "A厂PLC", 7), ("192.168.1.9", "", 3), ("10.0.0.2", "网关", 5)]
for ip, note, cnt in seed:
    conn.execute("INSERT OR REPLACE INTO clients (ip, first_seen, last_seen, prev_seen, request_count, note) VALUES (?,?,?,?,?,?)",
                 (ip, now - 200, now - 30, now - 230, cnt, note))
conn.commit()
conn.close()

# 启动（源码模式或正式 exe）
if RUN_SRC:
    cmd = [PY, SRC, "--test", "--no-license-check",
           "--config", CFG, "--http-port", str(PORT), "--ntp-port", str(NTP)]
    print("[e2e] 源码模式验证")
else:
    cmd = [os.path.join(E2E_DIR, "ntp_server.exe"), "--test", "--no-license-check",
           "--config", CFG, "--http-port", str(PORT), "--ntp-port", str(NTP)]
proc = subprocess.Popen(cmd, cwd=E2E_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[e2e] 启动 pid={proc.pid}")

def wait_port(timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False

try:
    assert wait_port(), "端口未在超时内就绪"
    print("[e2e] 端口就绪，等待同步线程首轮探测...")
    time.sleep(6)  # 给 sync_loop 至少一轮探测，填充 upstream 状态

    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    def post(path, obj):
        return _common.post_json(opener, path, obj, BASE)
    def get(path):
        _, d = _common.jget(opener, path, BASE)
        return d

    # 登录（/api/login 仅接受 form-urlencoded，非 JSON）
    login_data = urllib.parse.urlencode({"username": "admin", "password": PW}).encode()
    login_req = urllib.request.Request(
        BASE + "/api/login", data=login_data,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": BASE})
    login = json.loads(opener.open(login_req, timeout=5).read())
    assert login.get("ok") is True, f"登录失败: {login}"
    print("[e2e] 登录成功")

    # 1) 三层结构 + 客户端排序 + 备注
    topo = get("/api/topology")
    assert set(topo.keys()) >= {"upstreams", "self", "clients", "client_timeout"}, topo.keys()
    assert topo["self"]["running"] is True, "本机应运行中"
    clients = topo["clients"]
    ips = [c["ip"] for c in clients]

    def ip_key(ip):
        try:
            parts = [int(x) for x in ip.split(".")]
            if len(parts) == 4:
                return (0, tuple(parts))
        except Exception:
            pass
        return (1, ip)

    assert ips == sorted(ips, key=ip_key), f"客户端未按 IP 数值升序: {ips}"
    # 预置的 3 个客户端必须存在且相对顺序正确（排序键与实现一致）
    assert {"10.0.0.2", "10.0.0.5", "192.168.1.9"}.issubset(set(ips))
    assert ips.index("10.0.0.2") < ips.index("10.0.0.5") < ips.index("192.168.1.9")
    notes = {c["ip"]: c["note"] for c in clients}
    assert notes["10.0.0.5"] == "A厂PLC", f"备注未透传: {notes}"
    print(f"[e2e] 拓扑结构 OK：上游 {len(topo['upstreams'])} 个，客户端 {len(topo['clients'])} 个（IP 升序 + 备注 OK）")

    # 2) 上游「立即请求」路由
    fr = post("/api/upstream/request", {"host": f"127.0.0.1:19124"})
    assert fr.get("ok") is True and fr.get("host") == f"127.0.0.1:19124", f"立即请求失败: {fr}"
    print(f"[e2e] 上游「立即请求」路由 OK：{fr}")

    # 3) 客户端备注写回 + 持久化
    upd = post(f"/api/clients/10.0.0.5/note", {"note": "新备注E2E"})
    assert upd.get("ok") is True, f"备注写回失败: {upd}"
    topo2 = get("/api/topology")
    notes2 = {c["ip"]: c["note"] for c in topo2["clients"]}
    assert notes2["10.0.0.5"] == "新备注E2E", f"备注未持久化: {notes2}"
    print(f"[e2e] 客户端备注写回并持久化 OK：{notes2['10.0.0.5']}")

    # 4) 图形化拓扑：服务端实际吐出的页面必须包含画布、连线层与三层节点容器
    #    （前端抽成 frontend/*.html 后由构建期生成模块嵌入 exe，只有真正请求一次
    #     页面才能确认它确实随页面下发了）
    html = opener.open(urllib.request.Request(BASE + "/"), timeout=5).read().decode("utf-8", "ignore")
    for eid in ("topoGraphView", "topoListView", "topoSegGraph", "topoSegList",
                "topoGraph", "topoLinks", "topoUpNodes", "topoSelfNodes", "topoCliNodes"):
        assert 'id="%s"' % eid in html, "页面缺少图形拓扑容器 #%s" % eid
    # 注：此处原为 bindTopoNotes。该函数在 v1.2.12 随"客户端备注输入框"一起删除
    # （备注已收敛到「客户端管理 → 纯授时设备」），但断言没跟着改，于是本步骤长期
    # 必然失败 —— 一个"永远红"的 E2E 等于没有 E2E，还掩盖了真正的回归。
    # 现改为断言当前真实存在的右键菜单绑定函数。
    for fn in ("function renderTopoGraph(", "function drawTopoLinks(",
               "function setTopoView(", "function bindTopoCtxMenu("):
        assert fn in html, "页面缺少前端函数 %s" % fn
    print("[e2e] 图形化拓扑前端 OK：画布/连线层/三层容器与渲染函数均已随页面下发")

    print("\n[e2e] ✅ 全部断言通过：网络结构面板（拓扑接口 + 立即请求 + 备注 + 图形化前端）端到端验证成功")
finally:
    subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)
    print("[e2e] 已清理 ntp_server.exe 进程")
