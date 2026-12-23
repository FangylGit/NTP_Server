# -*- coding: utf-8 -*-
"""客户端集中管理 · 远程升级（OTA）端到端验证（v1.2.12 新增）。

【这个脚本专门验证什么】
用**真实打包出来的升级包**（客户端文件/升级包/NTPClient.exe）跑通中心侧整条链路：

    真实 exe → 服务端读版本资源 → 心跳响应里带升级指令 → HTTP 下载 → SHA256 比对

【为什么非要做这一步（这是本项目踩过的真实坑）】
服务端判定"有没有可下发的升级包"的唯一依据，是从升级包 exe 的 **Windows 版本资源**里
读出四段版本号。v1.2.11 打包的客户端 exe 恰恰**没有版本资源**，于是三处同时静默失效：
  ① 面板「客户端管理」页永远显示"升级包：未部署"；
  ② 升级接口恒返回 404 no_pkg；
  ③ 客户端永远不会被升级。
全程没有任何报错，只有现场"点了升级没反应"。单元测试测不到这一点 —— 因为它需要
一个真实 exe、真实的 Windows 版本资源、以及真实 HTTP 会话。因此必须端到端验证。

【覆盖的断言】
  1. 未部署升级包时，接口如实返回 404（不是 500、不是空响应）；
  2. 部署真实升级包后，心跳响应能读出正确版本号（证明版本资源可读）；
  3. 只有管理员点了「下发升级」才会带升级指令（不会无脑推给所有终端）；
  4. 客户端能按 PSK 下载到升级包，且字节数、SHA256 与中心声明完全一致；
  5. 密钥错误 / 总开关关闭时下载被拒（防止内网任意主机拉走可执行文件）。

【安全性】全程只操作 build/_e2e_ota 下的临时配置、临时库与临时升级包目录；
服务端以 clock_source=local 启动，绝不修改测试机时钟。

【两种运行形态】
  python 01_系统源码/e2e/e2e_client_ota.py                   # 源码模式（默认）
  set E2E_EXE=1 && python 01_系统源码/e2e/e2e_client_ota.py  # 交付包 exe 模式

exe 模式的必要性：两种形态的 BASE_DIR 不同（源码=01_系统源码/，exe=exe 所在目录），而
`client_upgrade_dir` 默认是**相对目录**「升级包」，必须相对 BASE_DIR 去拼。也就是说
"源码模式能升级"完全不能证明"交付包里能升级"。exe 模式会自动挑 release/ 下版本号最高的
交付包，整目录复制到 build/ 后再跑（严禁在交付包内就地运行，会残留 .grace.json 等），
并直接使用**交付包自带的那份** 客户端文件/升级包/NTPClient.exe 作为升级包。
"""
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import socket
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
E2E_DIR = os.path.join(ROOT, r"build\_e2e_ota")
LOGDIR = os.path.join(E2E_DIR, "logs")
CFG = os.path.join(E2E_DIR, "config_e2e_ota.ini")
DB = os.path.join(LOGDIR, "ota_stats.db")
REAL_PKG = os.path.join(ROOT, "02_win系统程序", "服务端", "升级包", "NTPClient.exe")  # 工作区里的真实升级包

PORT = 28099        # 面板 HTTP 端口（避开其它 E2E 脚本）
NTP_PORT = 19141    # 本机 NTP 服务端口（非 123，无需管理员权限）
PW = "E2eOtaTest_2026"
PSK = "e2e-ota-psk"
MC = "E2E-0001-0002-0003"      # 模拟一台终端上报的机器码
CLIENT_VER = "1.2.11"          # 模拟终端"当前版本"：低于升级包版本，才会被下发升级

# ---- 形态选择：源码 / 交付包 exe ----
E2E_EXE = os.environ.get("E2E_EXE", "").strip().lower() not in ("", "0", "false", "no")
LABEL = "源码模式"
if E2E_EXE:
    # 自动挑 release/ 下版本号最高的交付包（禁止写死版本号：历史上写死过版本号，
    # 升版后脚本仍在静默验证旧包，新功能"全部通过"其实从未被加载）
    rel_root = os.path.join(ROOT, "02_win系统程序", "发布包")
    cands = []
    for name in os.listdir(rel_root):
        m = re.fullmatch(r"NTP_Server_(\d+)\.(\d+)\.(\d+)", name)
        if m and os.path.isdir(os.path.join(rel_root, name)):
            cands.append((tuple(int(x) for x in m.groups()), name))
    assert cands, "release/ 下未找到任何交付版本目录，请先执行构建"
    cands.sort()
    ver_key, ver_name = cands[-1]
    src_client = os.path.join(rel_root, ver_name, "客户端文件")
    run_dir = os.path.join(E2E_DIR, "pkg_" + ver_name, "客户端文件")  # 复制到临时目录再跑
    if os.path.exists(os.path.dirname(run_dir)):
        shutil.rmtree(os.path.dirname(run_dir), ignore_errors=True)
    os.makedirs(os.path.dirname(run_dir), exist_ok=True)
    shutil.copytree(src_client, run_dir)  # 整目录复制（含 客户端工具/ 与 升级包/）
    EXE = os.path.join(run_dir, "ntp_server.exe")
    assert os.path.exists(EXE), "交付包内未找到 ntp_server.exe: %s" % EXE
    RUN_CWD = run_dir
    CMD = [EXE, "--test", "--no-license-check", "--config", CFG,
           "--http-port", str(PORT), "--ntp-port", str(NTP_PORT)]
    LABEL = "交付包 exe 模式（v%s）" % ".".join(str(x) for x in ver_key)
    # 交付包自带的升级包：配置里写**相对目录**，由服务端按 BASE_DIR(=run_dir) 去拼 ——
    # 这正是要验证的交付形态。绝不写绝对路径，否则等于没验证。
    UPGRADE_SETTING = "升级包"
    PKG_FILE = os.path.join(run_dir, "升级包", "NTPClient.exe")
    # 第 1 组用例要验证"未部署升级包"的行为，而交付包里本来就带着升级包 —— 先临时挪开。
    # （这里是复制到 build/ 的临时副本，动它不影响 release/ 下的正式交付包）
    if os.path.exists(PKG_FILE):
        shutil.move(PKG_FILE, PKG_FILE + ".e2e_bak")
else:
    # 源码模式：BASE_DIR = 01_系统源码/，那里没有"升级包"目录，故用绝对路径指向临时目录
    UPGRADE_SETTING = os.path.join(E2E_DIR, "升级包")
    PKG_FILE = os.path.join(UPGRADE_SETTING, "NTPClient.exe")
    RUN_CWD = os.path.join(ROOT, "01_系统源码")
    CMD = [PY, SRC, "--test", "--no-license-check", "--config", CFG,
           "--http-port", str(PORT), "--ntp-port", str(NTP_PORT)]
    os.makedirs(os.path.dirname(PKG_FILE), exist_ok=True)
    # 第 1 组用例要验证"未部署升级包"的行为。本脚本必须**可重复执行**：上一轮跑完后
    # 临时升级包目录里会留下 NTPClient.exe，若不先挪开，第 1 组断言就会看到这个旧包
    # 而拿到 200（历史现象：源码模式稳定误报 3 项，exe 模式却全绿 —— 差别只在这里）。
    # 这里与 exe 模式保持一致：挪到 .e2e_bak，第 3 步再放回来（源码模式改从工作区拷贝）。
    if os.path.exists(PKG_FILE):
        bak = PKG_FILE + ".e2e_bak"
        if os.path.exists(bak):
            os.remove(bak)          # 上一轮若中断在"挪走但没放回"，残留的备份先清掉
        shutil.move(PKG_FILE, bak)

os.makedirs(LOGDIR, exist_ok=True)
subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)

# 清空上次运行的临时库：本脚本必须可重复执行（上一轮留下的客户端记录、升级状态
# 会让"首次心跳不带升级指令"之类的断言失去意义）。
for _p in (DB, DB + "-wal", DB + "-shm", os.path.join(LOGDIR, "ntp_server.log")):
    if os.path.exists(_p):
        try:
            os.remove(_p)
        except OSError:
            pass

# 临时配置：本地时钟、超长同步间隔、开启集中管理并给出密钥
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

[client_mgmt]
client_mgmt_enabled = true
psk = {PSK}
offline_seconds = 180
upgrade_dir = {UPGRADE_SETTING}
""")

print(f"[e2e-ota] 启动实例 pid=?（{LABEL}）", flush=True)
print(f"[e2e-ota] BASE_DIR={RUN_CWD}", flush=True)
print(f"[e2e-ota] 升级包将被服务端从此处读取：{PKG_FILE}", flush=True)
proc = subprocess.Popen(CMD, cwd=RUN_CWD,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f"[e2e-ota] pid={proc.pid}", flush=True)

fails = []


def check(cond, msg):
    """记录一条断言结果（跑完全部用例再统一汇总）。"""
    if cond:
        print(f"[OK]   {msg}", flush=True)
    else:
        print(f"[FAIL] {msg}", flush=True)
        fails.append(msg)


def sha(path):
    """算文件 SHA256（用于比对"服务端认为的包"与"磁盘上的包"是不是同一份）。"""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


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


def heartbeat(version=CLIENT_VER, key=PSK, extra=None):
    """模拟客户端发一次心跳，返回 (HTTP 状态码, 响应体字典)。

    直接构造 JSON POST，不经过任何客户端代码 —— 目的是验证**服务端**的契约，
    客户端那侧已由 01_系统源码/客户端测试/test_client_center.py 单测覆盖。
    """
    payload = {"key": key, "machine_code": MC, "hostname": "E2E-TERMINAL",
               "client_version": version, "autostart": True}
    if extra:
        payload.update(extra)
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/api/client/heartbeat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def download_pkg(key=PSK, expect_code=200):
    """模拟客户端下载升级包，返回 (状态码, 原始字节或错误体, 响应头)。"""
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/api/client/pkg")
    if key is not None:
        req.add_header("X-Client-Key", key)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


try:
    assert wait_port(), "面板端口未在超时内就绪"
    time.sleep(2)

    # ---- 面板会话（用于「下发升级」这类管理员操作）----
    base = "http://127.0.0.1:%d" % PORT
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    def get(path):
        _, d = _common.jget(opener, path, base)
        return d

    def post(path, obj):
        return _common.post_json(opener, path, obj, base)

    login_req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/api/login",
        data=urllib.parse.urlencode({"username": "admin", "password": PW}).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base})
    login = json.loads(opener.open(login_req, timeout=10).read())
    check(login.get("ok") is True, "面板登录成功")

    # ============ 1. 未部署升级包时：如实报告"没有包"，且不误判为服务器错误 ============
    code, body, _ = download_pkg()
    check(code == 404, f"未部署升级包时下载返回 404（实际 {code}）")
    check(body and b"no_pkg" in body, "未部署升级包时给出明确原因 no_pkg（而非无响应的 500）")

    d = get("/api/managed-clients")
    check(d.get("pkg") in (None, {}), f"面板如实报告「升级包未部署」：{d.get('pkg')!r}")

    # ============ 2. 心跳鉴权与注册 ============
    code, resp = heartbeat(key="wrong-psk")
    check(code == 401, f"密钥错误的心跳被拒绝（HTTP {code}）")
    code, resp = heartbeat(key="")
    check(code == 401, "空密钥的心跳被拒绝（防漏配密钥后变成谁都能接入）")

    code, resp = heartbeat()
    check(code == 200 and resp.get("ok") is True, f"正确密钥的心跳被接受：{resp.get('error') or 'ok'}")
    check(resp.get("server_version"), f"心跳响应带回服务端版本：{resp.get('server_version')}")
    check(int(resp.get("heartbeat_interval") or 0) > 0,
          f"心跳响应带回心跳间隔：{resp.get('heartbeat_interval')} 秒")

    d = get("/api/managed-clients")
    mcs = [x.get("machine_code") for x in d.get("clients", [])]
    check(MC in mcs, f"该终端已出现在「受管客户端」列表中（{len(mcs)} 台）")
    rec = next((x for x in d.get("clients", []) if x.get("machine_code") == MC), {})
    check(rec.get("client_version") == CLIENT_VER,
          f"终端上报的版本被如实记录：{rec.get('client_version')}")
    check(not resp.get("upgrade"), "管理员未点「下发升级」时，心跳不会带升级指令（不无脑推送）")

    # ============ 3. 部署真实升级包 → 验证版本资源可读（本脚本的核心） ============
    check(os.path.exists(REAL_PKG), f"真实升级包存在：{REAL_PKG}")
    bak = PKG_FILE + ".e2e_bak"
    # 判定按**形态**，不按"备份文件是否存在"：两种模式的语义不同，混在一起会做错断言。
    if E2E_EXE:
        # exe 模式：把交付包自带的升级包原样放回（不另拷 —— 要验证的就是交付的那一份）
        check(os.path.exists(bak), "交付包自带升级包已备份，可原样放回")
        if os.path.exists(bak):
            shutil.move(bak, PKG_FILE)
        check(sha(PKG_FILE) == sha(REAL_PKG),
              "交付包自带的升级包与工作区那份内容一致（构建时确实是从工作区拷进去的）")
    else:
        # 源码模式：临时升级包目录里那份是上一轮遗留的，丢弃不用，改从工作区拷一份最新的
        if os.path.exists(bak):
            os.remove(bak)
        shutil.copy2(REAL_PKG, PKG_FILE)
        check(sha(PKG_FILE) == sha(REAL_PKG), "临时升级包目录已就位，内容与工作区一致")
    time.sleep(1.5)  # 等配置/包信息缓存过期（缓存键取 mtime+size，替换后自动失效）

    d = get("/api/managed-clients")
    pkg = d.get("pkg") or {}
    check(bool(pkg.get("version")), f"面板已识别升级包版本：{pkg.get('version')!r}"
          "（读不到版本资源时会一直显示「未部署」——v1.2.11 的真实缺陷）")
    check(len(str(pkg.get("version", "")).split(".")) == 3,
          f"升级包版本为三段式展示：{pkg.get('version')}")
    check(len(str(pkg.get("version_full", "")).split(".")) == 4,
          f"同时给出与 exe 属性页一致的四段式版本：{pkg.get('version_full')}")
    check(int(pkg.get("size") or 0) == os.path.getsize(PKG_FILE),
          f"升级包大小与磁盘文件一致：{pkg.get('size')} 字节")
    # 以"服务端实际会读的那个文件"为基准算 SHA256（exe 模式即交付包自带的那份）
    with open(PKG_FILE, "rb") as f:
        disk_sha = hashlib.sha256(f.read()).hexdigest()
    check(pkg.get("sha256") == disk_sha, "面板给出的 SHA256 与磁盘文件一致")

    # ============ 4. 心跳仍不带升级指令（须管理员显式下发） ============
    code, resp = heartbeat()
    check(not resp.get("upgrade"), "部署了升级包但未下发指令时，心跳仍不带 upgrade（防误升级）")

    # ============ 5. 管理员下发升级 → 心跳带上升级指令 ============
    r = post("/api/managed-clients/upgrade", {"machines": [MC]})
    check(r.get("ok") is True, f"下发升级指令成功：{r}")
    code, resp = heartbeat()
    up = resp.get("upgrade") or {}
    check(bool(up), "心跳已带回升级指令")
    check(up.get("version") == pkg.get("version"),
          f"指令中的目标版本与升级包一致：{up.get('version')} == {pkg.get('version')}")
    check(up.get("sha256") == disk_sha, "指令中带 SHA256，客户端据此校验完整性")
    check(int(up.get("size") or 0) == os.path.getsize(PKG_FILE), "指令中带升级包字节数")
    check(str(up.get("url", "")).startswith("/api/client/"), f"指令中给出下载地址：{up.get('url')}")

    # ============ 6. 模拟客户端真实下载升级包并校验 ============
    code, blob, headers = download_pkg()
    check(code == 200, f"携带正确密钥可下载升级包（HTTP {code}）")
    check(len(blob) == os.path.getsize(PKG_FILE),
          f"下载到的字节数与磁盘文件一致：{len(blob)} == {os.path.getsize(PKG_FILE)}")
    got_sha = hashlib.sha256(blob).hexdigest()
    check(got_sha == disk_sha, "下载内容的 SHA256 与中心声明一致（客户端据此判定可否替换自身）")
    check(headers.get("X-Pkg-Sha256") == disk_sha, "响应头 X-Pkg-Sha256 与内容校验一致")
    check(headers.get("Cache-Control") == "no-store",
          "响应禁止缓存（否则可能拿到旧版本包，升级后版本没变化）")
    check(blob[:2] == b"MZ", "下载内容确实是 PE 可执行文件（MZ 头）")

    # ============ 7. 下载鉴权：错误密钥 / 缺密钥一律拒绝 ============
    code, body, _ = download_pkg(key="wrong-psk")
    check(code == 401, f"错误密钥下载被拒绝（HTTP {code}）—— 防内网任意主机拉走可执行文件")
    code, body, _ = download_pkg(key=None)
    check(code == 401, f"不携带密钥下载被拒绝（HTTP {code}）")

    # ============ 8. 版本已一致时不再重复下发（防"永远提示要升级"） ============
    code, resp = heartbeat(version=pkg.get("version"))
    check(not resp.get("upgrade"),
          "客户端版本已追平目标版本后不再下发升级（否则会陷入反复升级的死循环）")

    # ============ 9. 客户端回报升级成功 → 清空目标版本 ============
    code, resp = heartbeat(extra={"upgrade_result": {"ok": True, "msg": "升级完成"}})
    check(code == 200, "客户端回报升级结果被接受")
    rec = next((x for x in get("/api/managed-clients").get("clients", [])
                if x.get("machine_code") == MC), {})
    check(rec.get("upgrade_state") == "done", f"升级状态记为 done：{rec.get('upgrade_state')}")
    check(not rec.get("target_version"), "升级成功后清空目标版本（避免中心反复下发）")

    # ============ 10. 总开关关闭后：心跳与下载一并被拒 ============
    with open(CFG, "r", encoding="utf-8") as f:
        text = f.read()
    with open(CFG, "w", encoding="utf-8") as f:
        f.write(text.replace("client_mgmt_enabled = true", "client_mgmt_enabled = false"))
    print("[e2e-ota] 已关闭集中管理总开关，等待配置热重载…", flush=True)
    time.sleep(9)  # 热重载周期为 5 秒，留足余量
    code, resp = heartbeat()
    check(code == 403 and resp.get("error") == "client_mgmt_disabled",
          f"总开关关闭后心跳被拒（HTTP {code} / {resp.get('error')}）")
    code, body, _ = download_pkg()
    check(code == 403, f"总开关关闭后升级包下载一并被拒（HTTP {code}）")

finally:
    print("[e2e-ota] 收尾：停止测试实例", flush=True)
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
