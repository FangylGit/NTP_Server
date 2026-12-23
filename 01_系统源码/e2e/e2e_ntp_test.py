# -*- coding: utf-8 -*-
"""「NTP 测试」接口端到端验证（v1.2.5 新增 /api/ntp/test）。

不依赖外网：本地起一个 UDP NTP 应答器（返回合法 NTP 报文），验证：
1. POST /api/ntp/test 对可达的本地应答器返回 ok/reachable/offset_ms；
2. 对未监听的端口返回 reason=timeout（报文送达链路失败，而非"未响应"掩盖）；
3. 非法地址（URL）直接返回 bad_host 且不发起查询；
4. 偏差超「可接受偏差」时仍 ok（仅告警），证明死锁已修复。
"""
import os
import sys
import time
import json
import socket
import struct
import subprocess
import shutil
import threading
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：post_json / jget 等 HTTP 助手单一真源
import http.cookiejar

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "01_系统源码", "ntp_server.py")
PY = sys.executable  # 使用当前解释器（须为含依赖的 32 位 Python）
E2E_DIR = os.path.join(ROOT, r"build\_e2e_topo")
LOGDIR = os.path.join(E2E_DIR, "logs_ntp_test")
CFG = os.path.join(E2E_DIR, "config_ntp_test.ini")
DB = os.path.join(LOGDIR, "ntp_stats.db")
PORT = 28097          # 面板 HTTP 端口
NTP_RESP = 19130      # 本地 NTP 应答器端口（由本脚本接管）
PW = "E2eNtpTest_2026"
NTP_EPOCH = 2208988800  # 1900-01-01 → 1970-01-01

subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)
os.makedirs(LOGDIR, exist_ok=True)

# ---- 临时配置：local 时钟（不改动测试机时间），上游指向本机应答器 ----
with open(CFG, "w", encoding="utf-8") as f:
    f.write(f"""[server]
ntp_port = 19126
http_port = {PORT}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = local
upstream_servers = 127.0.0.1:{NTP_RESP}

[sync]
clock_source = local
upstream_servers = 127.0.0.1:{NTP_RESP}
sync_interval = 30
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

# ---- 本地 UDP NTP 应答器（返回合法 NTP 报文；transmit 时间故意 +2s 以制造可测偏差）----
def _ntp_time(dt):
    sec = int(dt)
    frac = int((dt - sec) * 2 ** 32)
    return sec, frac

def ntp_responder(skew=0.0):
    """在一个独立线程里监听 UDP，对收到的 48 字节请求回一个合法 NTP 服务器报文。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", NTP_RESP))
    srv.settimeout(1.0)
    while not _stop.is_set():
        try:
            data, addr = srv.recvfrom(48)
        except socket.timeout:
            continue
        if len(data) < 48:
            continue
        now = time.time() + skew  # 故意制造偏差（验证偏差透传/告警）
        sec, frac = _ntp_time(now)
        pkt = bytearray(48)
        pkt[0] = (0 << 6) | (3 << 3) | 4   # LI=0 VN=3 Mode=4(server)
        pkt[1] = 2                          # stratum 2
        pkt[2] = 6                          # poll
        pkt[3] = 0xEC                       # precision -20
        # root delay / dispersion = 0
        pkt[12:16] = b"GPS "                # ref id
        # reference timestamp（NTP 报文使用 1900 纪元，需 +NTP_EPOCH）
        rs, rf = _ntp_time(now - 1.0)
        struct.pack_into("!II", pkt, 16, (rs + NTP_EPOCH) & 0xFFFFFFFF, rf)
        # originate = 请求里的 transmit（bytes 40-47）
        pkt[24:32] = data[40:48]
        # receive timestamp
        struct.pack_into("!II", pkt, 32, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        # transmit timestamp
        struct.pack_into("!II", pkt, 40, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        srv.sendto(bytes(pkt), addr)
    srv.close()

_stop = threading.Event()
resp_thread = threading.Thread(target=ntp_responder, kwargs={"skew": 2.0}, daemon=True)
resp_thread.start()

def udp_blackhole(port):
    """绑定端口但收到即丢弃、永不应答：使对端 recvfrom 必然超时（干净模拟"报文送达失败"）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(1.0)
    while not _stop.is_set():
        try:
            s.recvfrom(65535)
        except socket.timeout:
            continue
    s.close()

# 黑洞端口：19131 监听但永远不应答 → 客户端 recvfrom 超时 → reason=timeout
bh_thread = threading.Thread(target=udp_blackhole, args=(19131,), daemon=True)
bh_thread.start()

# ---- 启动 ntp_server（E2E_EXE=1 时用正式 exe；否则源码模式免去重新打包）----


def _latest_release_exe(root):
    """自动定位 release 下版本号最大的 ntp_server.exe。

    历史缺陷：路径曾硬编码为 1.2.5，升版后 E2E 会静默验证旧包，
    新功能看上去"通过"实际从未被测到。这里按语义化版本号排序取最新。
    """
    rel = os.path.join(root, "02_win系统程序", "发布包")
    best, best_ver = None, None
    for name in os.listdir(rel):
        if not name.startswith("NTP_Server_"):
            continue
        parts = name[len("NTP_Server_"):].split(".")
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


if os.environ.get("E2E_EXE") == "1":
    EXE = _latest_release_exe(ROOT)
    shutil.copy(EXE, os.path.join(E2E_DIR, "ntp_server.exe"))
    cmd = [os.path.join(E2E_DIR, "ntp_server.exe"), "--test", "--no-license-check",
           "--config", CFG, "--http-port", str(PORT), "--ntp-port", "19126"]
    print(f"[e2e-ntp-test] 正式 exe 模式验证: {EXE}")
else:
    cmd = [PY, SRC, "--test", "--no-license-check",
           "--config", CFG, "--http-port", str(PORT), "--ntp-port", "19126"]
    print(f"[e2e-ntp-test] 源码模式验证")
proc = subprocess.Popen(cmd, cwd=E2E_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[e2e-ntp-test] 启动 pid={proc.pid}")

def wait_port(timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False

fails = []  # 收集失败断言（最终统一汇总）

def check(cond, msg):
    if cond:
        print(f"[OK] {msg}")
    else:
        print(f"[FAIL] {msg}")
        fails.append(msg)

try:
    assert wait_port(), "面板端口未在超时内就绪"
    time.sleep(2)
    base = "http://127.0.0.1:%d" % PORT
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    def post(path, obj):
        return _common.post_json(opener, path, obj, base)
    def get(path):
        _, d = _common.jget(opener, path, base)
        return d

    # 登录
    login_req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/api/login",
        data=urllib.parse.urlencode({"username": "admin", "password": PW}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Origin": f"http://127.0.0.1:{PORT}"})
    login = json.loads(opener.open(login_req, timeout=8).read())
    check(login.get("ok") is True, "登录成功")

    # 1) 可达的本地应答器（+2s 偏差）应返回 ok/reachable，且 offset≈2000ms
    r = post("/api/ntp/test", {"host": "127.0.0.1", "port": NTP_RESP, "samples": 3, "timeout": 2})
    print("    可达测试返回:", json.dumps({k: r.get(k) for k in
        ("ok", "reachable", "reason", "offset_ms", "resolved_ip", "response_count", "total_count")},
        ensure_ascii=False))
    check(r.get("ok") is True, "可达应答器 ok=True")
    check(r.get("reachable") is True, "可达应答器 reachable=True")
    check(r.get("offset_ms") is not None and abs(r["offset_ms"]) > 1000,
          "偏差约 2s 被如实上报（offset_ms≈%.0f）" % (r.get("offset_ms") or 0))
    check(r.get("reason") == "ok", "reachable 场景 reason=ok（未被阈值二次掩盖）")
    check(r.get("response_count", 0) >= 1, "至少收到 1 个响应")

    # 2) 未监听的端口 → reason=timeout（链路失败，区分于"未响应掩盖"）
    r2 = post("/api/ntp/test", {"host": "127.0.0.1", "port": 19131, "samples": 2, "timeout": 1.2})
    print("    超时测试返回:", json.dumps({k: r2.get(k) for k in
        ("ok", "reachable", "reason")}, ensure_ascii=False))
    check(r2.get("ok") is False, "未监听端口 ok=False")
    check(r2.get("reason") == "timeout", "未监听端口 reason=timeout（报表文无法送达）")
    check("无响应" in (r2.get("advice") or ""), "超时给出可操作排查建议")

    # 3) 非法地址 → bad_host
    r3 = post("/api/ntp/test", {"host": "http://192.168.1.1"})
    check(r3.get("reason") == "bad_host", "URL 地址 reason=bad_host")
    check(r3.get("reachable") is False, "bad_host 不发起查询")

finally:
    _stop.set()
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()

print("\n===== E2E 结果汇总 =====")
if fails:
    print(f"存在 {len(fails)} 项失败：")
    for m in fails:
        print("  -", m)
    sys.exit(1)
else:
    print("全部通过 ✅")
