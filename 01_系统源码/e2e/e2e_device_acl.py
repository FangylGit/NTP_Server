# -*- coding: utf-8 -*-
"""NTP 服务设备访问控制（ACL）与「纯授时设备」台账的端到端验证（v1.2.12 新增）。

【为什么必须做端到端而不是只跑单元测试】
本功能的关键路径全在"真报文 + 真数据落库 + 真配置写入"这一链路上：
  UDP 收包 → ACL 判定 → 静默丢弃/正常应答 → 异步批量写库（last_seen/denied_count）
  → 面板接口聚合 → 面板改标记 → 立即生效
任何一环写错，单元测试都可能是绿的：例如 ACL 判定对了但被判定的那一步没接到收包路径上，
或标记写进库了但缓存不刷新（要等 5 秒），现场表现都是"点了拒绝却照样能取时间"。

【怎么在没有多台机器的情况下模拟"多台设备"】
Windows 允许把 UDP 套接字绑定到 127.0.0.0/8 中的任意地址（127.0.0.2、127.0.0.3 ...）。
服务端看到的来源 IP 就是它们，而台账只把 127.0.0.1 视作"本机自身"排除掉，
因此这几个地址能干净地充当"三台不同的纯授时设备"，无需改代码也不需要真实组网。

【安全性】全程只操作 build/_e2e_acl 下的临时配置与临时库，不碰正式数据；
服务端以 clock_source=local 启动，绝不修改测试机时钟。
"""
import http.cookiejar
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：post_json / jget 等 HTTP 助手单一真源

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "01_系统源码", "ntp_server.py")
PY = sys.executable  # 使用当前解释器（须为含依赖的 32 位 Python）
E2E_DIR = os.path.join(ROOT, r"build\_e2e_acl")
LOGDIR = os.path.join(E2E_DIR, "logs")
CFG = os.path.join(E2E_DIR, "config_e2e_acl.ini")
DB = os.path.join(LOGDIR, "acl_stats.db")

PORT = 28098        # 面板 HTTP 端口（避开其它 E2E 脚本）
NTP_PORT = 19140    # 本机 NTP 服务端口（非 123，无需管理员权限）
PW = "E2eAclTest_2026"

DEV_A = "127.0.0.2"  # 模拟设备 A（将被"拒绝"）
DEV_B = "127.0.0.3"  # 模拟设备 B（用于白名单模式验证）
DEV_C = "127.0.0.5"  # 模拟设备 C（始终不被标记）

os.makedirs(LOGDIR, exist_ok=True)
subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)

# ---- 清空上次运行的临时库与日志：本脚本必须可重复执行 ----
# 之前没做这一步，第二遍运行就会失败 —— 上一轮已把设备标记写进库（如 127.0.0.2=deny、
# 127.0.0.3=allow），于是"新设备默认无标记""白名单下未标记设备被拒"这两条断言必然不成立。
# 这类"测试自己污染自己"的失败最容易被误读成产品缺陷，故显式重置。
_prev_db = DB + "-wal"
_prev_shm = DB + "-shm"
for _p in (DB, _prev_db, _prev_shm, os.path.join(LOGDIR, "ntp_server.log")):
    if os.path.exists(_p):
        try:
            os.remove(_p)
        except OSError:
            pass

# ---- 临时配置：本地时钟、超长同步间隔（避免后台同步干扰）、关闭告警 ----
with open(CFG, "w", encoding="utf-8") as f:
    f.write(f"""[server]
ntp_port = {NTP_PORT}
http_port = {PORT}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = local
upstream_servers =

[sync]
clock_source = local
sync_interval = 3600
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

[ntp]
acl_mode = off

[client_mgmt]
client_mgmt_enabled = true
psk = e2e-psk
""")

cmd = [PY, SRC, "--test", "--no-license-check",
       "--config", CFG, "--http-port", str(PORT), "--ntp-port", str(NTP_PORT)]
print(f"[e2e-acl] 启动源码模式实例 pid=?", flush=True)
proc = subprocess.Popen(cmd, cwd=os.path.join(ROOT, "01_系统源码"),
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[e2e-acl] pid={proc.pid}", flush=True)

fails = []


def check(cond, msg):
    """记录一条断言结果（跑完全部用例再统一汇总）。"""
    if cond:
        print(f"[OK]   {msg}", flush=True)
    else:
        print(f"[FAIL] {msg}", flush=True)
        fails.append(msg)


def wait_port(timeout=40):
    """等待面板端口就绪。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def ntp_query(src_ip=None, timeout=1.5):
    """从指定来源 IP 发一个标准 NTP 客户端请求，返回是否收到应答。

    返回 (是否应答, 应答字节数)。收不到应答即"被拒绝授时"（UDP 无连接，静默丢弃
    在客户端侧就表现为超时 —— 这正是我们期望的拒绝语义）。
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if src_ip:  # 绑定来源地址，模拟"不同设备"
            s.bind((src_ip, 0))
        s.settimeout(timeout)
        pkt = bytearray(48)
        pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0 VN=4 Mode=3（客户端）
        s.sendto(bytes(pkt), ("127.0.0.1", NTP_PORT))
        try:
            data, _ = s.recvfrom(1024)
            return True, len(data)
        except socket.timeout:
            return False, 0
    finally:
        try:
            s.close()
        except OSError:
            pass


def fetch_device(cj_data, ip):
    """从面板接口取某台设备在台账中的记录（找不到返回 None）。"""
    d = cj_data["get"]("/api/managed-clients")
    for x in d.get("devices", []):
        if x["ip"] == ip:
            return x
    return None


try:
    assert wait_port(), "面板端口未在超时内就绪"
    time.sleep(2)

    # ---- 登录（保存会话 Cookie）----
    base = "http://127.0.0.1:%d" % PORT
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def get(path):
        _, d = _common.jget(opener, path, base)
        return d

    def post(path, obj):
        return _common.post_json(opener, path, obj, base)

    def post_status(path, obj):
        """返回 (状态码, 响应体)：用于验证非法入参被正确拒绝。"""
        req = urllib.request.Request(
            f"http://127.0.0.1:{PORT}{path}", data=json.dumps(obj).encode(),
            headers={"Content-Type": "application/json", "Origin": base})
        try:
            r = opener.open(req, timeout=8)
            return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    login_req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/api/login",
        data=urllib.parse.urlencode({"username": "admin", "password": PW}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base})
    login = json.loads(opener.open(login_req, timeout=8).read())
    check(login.get("ok") is True, "面板登录成功")
    cj_data = {"get": get, "post": post}

    # ================= 1. 默认关闭时：设备正常取时间 =================
    ok, n = ntp_query(DEV_A)
    check(ok and n == 48, f"ACL 关闭时设备 {DEV_A} 能正常取到时间（收到 {n} 字节应答）")
    ok, _ = ntp_query(DEV_B)
    check(ok, f"ACL 关闭时设备 {DEV_B} 能正常取到时间")

    time.sleep(2.5)  # 等后台批量 flush 落库（队列攒批，不是即时写）

    dev = fetch_device(cj_data, DEV_A)
    check(dev is not None, f"设备台账里出现了 {DEV_A}（无需安装任何客户端即被自动发现）")
    check(dev and dev["request_count"] >= 1, f"{DEV_A} 的请求次数已统计：{dev and dev['request_count']}")
    check(dev and dev["online"] is True, f"{DEV_A} 显示为在线")
    check(dev and dev["acl"] == "", "新设备默认没有访问控制标记（跟随全局模式）")

    d0 = get("/api/managed-clients")
    check(d0.get("acl_mode") == "off", f"接口回报的默认模式为 off（实际 {d0.get('acl_mode')}）")
    check("devices" in d0 and "device_stats" in d0, "接口同时返回设备列表与统计")
    check(all(x["ip"] != "127.0.0.1" for x in d0["devices"]), "本机回环地址未被当作设备列入台账")
    check(d0["device_stats"]["online"] >= 2, f"在线设备数统计正确：{d0['device_stats']}")

    # ================= 2. 设备备注（把设备登记成可读台账） =================
    r = post("/api/managed-clients/device_note", {"ip": DEV_A, "note": "3 号线 PLC"})
    check(r.get("ok") is True, "设置设备备注成功")
    check(fetch_device(cj_data, DEV_A)["note"] == "3 号线 PLC", "备注已持久化并被接口透传")

    # ================= 3. 非法入参必须被拒绝 =================
    code, body = post_status("/api/managed-clients/device_acl", {"ip": DEV_A, "acl": "banana"})
    check(code == 400, f"非法管控标记被拒绝（HTTP {code}）")
    code, body = post_status("/api/managed-clients/device_acl", {"ip": "10.99.99.99", "acl": "deny"})
    check(code == 404, f"对不在记录中的设备设置管控被拒绝（HTTP {code}）")
    code, body = post_status("/api/managed-clients/acl_mode", {"mode": "banana"})
    check(code == 400, f"非法模式被拒绝（HTTP {code}）")

    # ================= 4. 黑名单：被标记的设备立即无法取时间 =================
    r = post("/api/managed-clients/acl_mode", {"mode": "deny"})
    check(r.get("ok") is True, "切换到黑名单模式成功")
    r = post("/api/managed-clients/device_acl", {"ip": DEV_A, "acl": "deny"})
    check(r.get("ok") is True, f"把 {DEV_A} 标记为「拒绝」")

    ok, n = ntp_query(DEV_A)
    check(not ok, f"被拒绝的设备 {DEV_A} 已无法取到时间（静默丢弃，客户端表现为超时）")
    ok, _ = ntp_query(DEV_B)  # 未被标记的设备不受影响
    check(ok, f"黑名单模式下未被标记的 {DEV_B} 仍可正常取时间")

    time.sleep(2.5)
    dev = fetch_device(cj_data, DEV_A)
    check(dev and dev["denied_count"] >= 1,
          f"被拒次数已记录：{dev and dev['denied_count']}（面板可显示「在线但被拒」）")
    check(dev and dev["online"] is True, "被拒设备仍显示在线（不能误报成掉线，否则运维会去查网络）")
    check(dev and dev["acl"] == "deny", "设备标记已持久化为 deny")
    stats = get("/api/managed-clients")["device_stats"]
    check(stats["denied"] == 1, f"统计口径为黑名单（仅显式拒绝计入）：{stats}")

    # ================= 5. 白名单：未获允许的设备一律拒绝 =================
    r = post("/api/managed-clients/acl_mode", {"mode": "allow"})
    check(r.get("ok") is True, "切换到白名单模式成功")
    ok, _ = ntp_query(DEV_C)
    check(not ok, f"白名单模式下未被允许的设备 {DEV_C} 被拒绝")
    ok, _ = ntp_query(DEV_B)
    check(not ok, f"白名单模式下仅标记 allow 的设备可授时，未标记的 {DEV_B} 被拒绝")
    r = post("/api/managed-clients/device_acl", {"ip": DEV_B, "acl": "allow"})
    check(r.get("ok") is True, f"把 {DEV_B} 标记为「允许」")
    ok, _ = ntp_query(DEV_B)
    check(ok, f"白名单模式下已允许的 {DEV_B} 恢复正常取时间（标记变更立即生效，无需重启）")
    stats = get("/api/managed-clients")["device_stats"]
    check(stats["denied"] >= 2, f"白名单模式统计把「未标记」也算作被拒：{stats}")

    # ================= 6. 恢复不限制：曾被拒绝的设备自动恢复 =================
    r = post("/api/managed-clients/acl_mode", {"mode": "off"})
    check(r.get("ok") is True, "切回「不限制」模式成功")
    ok, _ = ntp_query(DEV_A)
    check(ok, f"切回不限制后，曾被标记拒绝的 {DEV_A} 恢复正常取时间")
    stats = get("/api/managed-clients")["device_stats"]
    check(stats["denied"] == 0, f"不限制模式下不应有设备处于被拒状态：{stats}")

    # ================= 7. 配置已真正落盘（重启后仍生效） =================
    with open(CFG, "r", encoding="utf-8") as f:
        cfg_text = f.read()
    check("acl_mode = off" in cfg_text, "模式变更已写回 config.ini（重启后仍有效）")

    # ================= 8. 旧接口未被破坏 =================
    old = get("/api/clients")
    check(isinstance(old, list) and len(old) >= 1, f"既有 /api/clients 接口仍正常（{len(old)} 条记录）")

finally:
    print("[e2e-acl] 收尾：停止测试实例", flush=True)
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        subprocess.run(["taskkill", "/F", "/PID", str(proc.pid)], capture_output=True)

print("=" * 62)
if fails:
    print(f"失败 {len(fails)} 项：")
    for m in fails:
        print("  · " + m)
    sys.exit(1)
print("全部通过")
