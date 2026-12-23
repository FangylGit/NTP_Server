# -*- coding: utf-8 -*-
"""路由鉴权端到端验证：起真实实例，逐个路由发真实请求验证「谁能访问」。

为什么必须有这个脚本
--------------------
P1b 把「路由的鉴权级别」从「由代码位置决定」改成「由 ROUTE_AUTH 显式声明」。
单元测试只能证明声明表与源码字面量一致、_route_level() 返回值正确，
**无法证明真实 HTTP 请求是否被正确拦截** —— 那取决于 Handler 里关卡的
实际执行顺序与守卫条件。只有起真实实例发真实请求才能验证。

验证矩阵
--------
匿名应放行 : GET /api/machine-code · /login · /health · /ready
匿名应拦下 : GET /api/status · /api/config · /api/diagnose · /api/managed-clients
             POST /api/config · /api/restart · /api/reload
页面跳转   : GET / 与 /index.html 未登录时 302 → /login
PSK 路由   : GET /api/client/pkg 无密钥时应 401
fail-closed: 未登记路由 /api/definitely-not-registered 匿名访问应 401 而非 404
             （证明「忘记登记」的失败方向是安全的，而不是默认放行）
登录后放行 : GET /api/status · /api/config · /api/managed-clients · /
登录后未登记路由 → 404（证明关卡之后确实走到了 404 兜底）
告警域     : GET /api/alarm-stats 返回结构含 stats/silence；
             POST /api/alarm-silence 静默 30 分钟真的生效、minutes=0 真的取消
             （P3 把告警域抽到 alarm.py 后，验证 Handler 调用点仍能真正服务）
Modbus 域  : 真发一条 Modbus TCP 读保持寄存器（功能码 03），校验报文结构与时值合法；
             再验证面板侧读到的是 **modbus 模块里那一份**统计（/api/status、/api/modbus-clients）
             与 Prometheus 计数（/metrics）—— 这三处此前都曾因"状态留在主模块"而永远显示 0。
             单测能证明函数搬对了，但证明不了"域外读取点改对了"，只有发真实请求才能覆盖。

运行
----
    python 01_系统源码/e2e/e2e_route_auth.py
所有临时文件落在 build/_e2e_route/，不触碰交付包与工作区正式配置。
"""
import datetime  # 构造期望的"显示时区当前时间"（校验寄存器时值）
import http.cookiejar  # 导入 Cookie 容器供登录会话保持使用
import json  # 导入 json 模块供构造请求体使用
import os  # 导入 os 模块供路径处理使用
import socket  # Modbus TCP 真实连接
import struct  # Modbus 报文打包解析
import subprocess  # 导入 subprocess 模块供拉起服务端使用
import sys  # 导入 sys 模块供解释器路径与退出码使用
import time  # 导入 time 模块供等待就绪使用
import urllib.error  # 导入 urllib.error 以捕获 4xx 响应（不被当成异常中断）
import urllib.parse  # 导入 urllib.parse 供表单编码使用
import urllib.request  # 导入 urllib.request 供发送 HTTP 请求使用

HERE = os.path.dirname(os.path.abspath(__file__))  # 本脚本目录：01_系统源码/e2e
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))  # 项目根目录
WORK = os.path.join(ROOT, "build", "_e2e_route")  # 临时工作目录（可随时清空）
CFG = os.path.join(WORK, "config.ini")  # 临时配置
LOGDIR = os.path.join(WORK, "logs")  # 临时日志/数据库目录
SRC = os.path.join(ROOT, "01_系统源码", "ntp_server.py")  # 被测服务端源码

HTTP_PORT = 8898  # 高位端口，避开现场常用端口与预览实例
NTP_PORT = 19124  # 避开预览实例的 19123
MODBUS_PORT = 15020  # Modbus TCP 测试端口（高位，避开交付默认 5020）
MODBUS_UNIT = 1  # 从站地址（与配置一致）
DISPLAY_TZ_HOURS = 8.0  # 显示时区偏移（默认 UTC+8，用于校验寄存器时值）
BASE = "http://127.0.0.1:%d" % HTTP_PORT  # 服务基地址
ADMIN_PW = "e2ePass123"  # 临时实例的管理员口令（明文，启动时自动转 PBKDF2）

RESULTS = []  # 收集所有断言结果


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止自动跟随 302，否则无法验证「页面跳转到登录页」这一行为。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # 返回 None 让 urllib 抛 HTTPError，从而拿到原始状态码


class Client(object):
    """面板 HTTP 客户端；带 Cookie 罐，登录会话自动保持。"""

    def __init__(self):
        cj = http.cookiejar.CookieJar()  # Cookie 罐
        self.op = urllib.request.build_opener(  # 构造带 Cookie 与禁跳转的 opener
            urllib.request.HTTPCookieProcessor(cj), NoRedirect())

    def request(self, method, path, body=None, headers=None):
        """发送请求，返回 (状态码, 响应正文)。4xx/5xx 也正常返回，不抛异常。"""
        data = None  # 请求体
        hdrs = dict(headers or {})  # 请求头副本
        if method != "GET":  # 会话写接口要求同源（CSRF 防护）：模拟浏览器带 Origin
            hdrs.setdefault("Origin", BASE)
        if body is not None:
            if isinstance(body, dict):
                data = urllib.parse.urlencode(body).encode("utf-8")  # 表单编码
                hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
            else:
                data = body  # 已是 bytes
        req = urllib.request.Request(BASE + path, data=data, headers=hdrs, method=method)
        try:
            with self.op.open(req, timeout=10) as r:  # 使用上下文管理器自动管理资源
                return r.status, r.read()
        except urllib.error.HTTPError as e:  # 4xx/5xx
            return e.code, e.read()
        except Exception as e:  # 连接层异常
            return 0, str(e).encode("utf-8")

    def get(self, path, headers=None):
        return self.request("GET", path, headers=headers)

    def post(self, path, body=None, headers=None):
        return self.request("POST", path, body=body, headers=headers)

    def login(self):
        """表单登录，返回 (状态码, 正文)。"""
        return self.post("/api/login", {"username": "admin", "password": ADMIN_PW})


def check(name, got, expect, detail=""):
    """记录一条断言结果。expect 为集合，命中任一即通过。"""
    ok = got in expect  # 条件判断：条件成立时执行
    RESULTS.append((ok, name, got, expect, detail))  # 收集结果
    print("  %s %-52s got=%-4s expect=%-12s %s"
          % ("[PASS]" if ok else "[FAIL]", name, got, "/".join(str(e) for e in expect), detail),
          flush=True)
    return ok


# ---------------------------------------------------------------- 环境准备
def write_config():
    """生成临时 config.ini：只监听本机、用高位端口、clock_source=local（绝不校本机时钟）。"""
    os.makedirs(LOGDIR, exist_ok=True)  # 确保日志目录存在
    text = (
        "[server]\n"
        "bind_addr = 127.0.0.1\n"
        "http_port = %d\n"
        "ntp_port = %d\n"
        "clock_source = local\n"
        "tls_enabled = false\n"
        "\n"
        "[auth]\n"
        "admin_user = admin\n"
        "admin_password = %s\n"
        "session_timeout = 3600\n"
        "\n"
        "[storage]\n"
        "log_dir = %s\n"
        "db_path = %s\n"
        "\n"
        "[modbus]\n"
        "enabled = true\n"
        "port = %d\n"
        "unit_id = %d\n"
        "base_addr = 0\n"
        "\n"
        "[logging]\n"
        "log_level = WARNING\n"
        % (HTTP_PORT, NTP_PORT, ADMIN_PW, LOGDIR.replace("\\", "/"),
           os.path.join(LOGDIR, "ntp_stats.db").replace("\\", "/"),
           MODBUS_PORT, MODBUS_UNIT)
    )
    with open(CFG, "w", encoding="utf-8") as f:  # 使用上下文管理器自动管理资源
        f.write(text)  # 将配置写入文件


def wait_ready(proc, timeout=60.0):
    """等服务端就绪：/health 返回 200 即认为可用。"""
    t0 = time.time()  # 起始时刻
    probe = Client()  # 独立客户端（不带 Cookie）
    while time.time() - t0 < timeout:  # 遍历循环处理集合元素
        if proc.poll() is not None:  # 进程已退出
            return False  # 启动失败
        st, _ = probe.get("/health")  # 存活探针
        if st == 200:  # 条件判断：条件成立时执行
            return True  # 返回结果给调用方
        time.sleep(0.4)  # 线程休眠指定秒数
    return False  # 超时


# ---------------------------------------------------------------- 测试主体
def test_anonymous():
    """匿名访问：验证公开路由放行、受保护路由被拦、未登记路由 fail-closed。"""
    print("\n--- 匿名访问（未登录）---", flush=True)
    c = Client()  # 全新客户端，无会话

    # 公开路由：必须放行
    st, _ = c.get("/api/machine-code")  # 授权工具取机器码
    check("GET /api/machine-code （公开）", st, {200})
    st, _ = c.get("/login")  # 登录页
    check("GET /login （需激活免登录）", st, {200})
    st, _ = c.get("/health")  # 存活探针
    check("GET /health （需激活免登录）", st, {200})
    st, _ = c.get("/ready")  # 就绪探针（依赖 DB/NTP socket，允许 503）
    check("GET /ready （就绪探针）", st, {200, 503})

    # 受保护路由：必须 401
    for path in ("/api/status", "/api/config", "/api/diagnose",
                 "/api/managed-clients", "/api/topology", "/api/sync-audit"):
        st, _ = c.get(path)
        check("GET %s （需登录）" % path, st, {401, 403})

    # 敏感写接口：必须 401（历史缺陷：这些曾缺少会话校验）
    for path in ("/api/config", "/api/restart", "/api/reload"):
        st, _ = c.post(path, b"")
        check("POST %s （需登录）" % path, st, {401, 403})

    # 页面：未登录应跳转登录页
    st, _ = c.get("/")
    check("GET / （页面跳登录）", st, {302})
    st, _ = c.get("/index.html")
    check("GET /index.html （页面跳登录）", st, {302})

    # PSK 路由：无密钥必须 401
    st, _ = c.get("/api/client/pkg")
    check("GET /api/client/pkg （无 PSK）", st, {401})
    st, _ = c.post("/api/client/heartbeat", json.dumps({"machine_code": "MC-X"}).encode(),
                   {"Content-Type": "application/json"})
    check("POST /api/client/heartbeat （无 PSK）", st, {401, 400, 403})

    # fail-closed：未登记路由匿名访问必须被拦（401），而不是 404 或 200
    st, _ = c.get("/api/definitely-not-registered")
    check("GET /api/definitely-not-registered （未登记→fail-closed）", st, {401})


def test_authed():
    """登录后访问：验证受保护路由放行、未登记路由落到 404 兜底。"""
    print("\n--- 登录后访问 ---", flush=True)
    c = Client()  # 全新客户端
    st, body = c.login()  # 登录
    check("POST /api/login （正确口令）", st, {200}, detail=body.decode("utf-8", "ignore")[:60])
    if st != 200:  # 登录失败则后续无法继续
        return

    st, _ = c.get("/api/status")
    check("GET /api/status （已登录）", st, {200})
    st, _ = c.get("/api/config")
    check("GET /api/config （已登录）", st, {200})
    st, _ = c.get("/api/managed-clients")
    check("GET /api/managed-clients （已登录）", st, {200})
    st, _ = c.get("/")
    check("GET / （已登录，返回面板）", st, {200})

    # ---- 告警域（P3 抽到 alarm.py 之后，必须验证它仍能通过面板路径真实工作）----
    # 为什么放在这个 E2E 里：告警域的状态与函数搬了家，单测能证明"函数搬对了"，
    # 但**证明不了**"Handler 调用点改对了、拆分后仍能真正服务"。Handler 里对
    # 告警的调用是在两个不同分支（GET /api/alarm-stats 与 POST /api/alarm-silence），
    # 只有发真实请求才能覆盖。
    st, body = c.get("/api/alarm-stats")
    check("GET /api/alarm-stats （告警聚合统计）", st, {200},
          detail=body.decode("utf-8", "ignore")[:60])
    struct_ok = False
    try:
        payload = json.loads(body.decode("utf-8"))
        # 面板依赖这两个键渲染卡片与静默状态，缺一即为契约破坏
        struct_ok = isinstance(payload, dict) and "stats" in payload and "silence" in payload
    except Exception:  # 兜底：解析失败即判定结构不符
        struct_ok = False
    check("GET /api/alarm-stats 返回结构含 stats/silence", 200 if struct_ok else 0, {200})

    st, body = c.post("/api/alarm-silence", b"minutes=30&reason=e2e")
    silenced = False
    try:
        silenced = bool(json.loads(body.decode("utf-8"))["status"]["silenced"])
    except Exception:  # 兜底
        silenced = False
    check("POST /api/alarm-silence （静默 30 分钟）", st, {200},
          detail=body.decode("utf-8", "ignore")[:60])
    check("静默状态真的生效（silenced=true）", 200 if silenced else 0, {200})

    st, body = c.post("/api/alarm-silence", b"minutes=0")
    cleared = False
    try:
        cleared = not bool(json.loads(body.decode("utf-8"))["status"]["silenced"])
    except Exception:  # 兜底
        cleared = False
    check("POST /api/alarm-silence （minutes=0 取消静默）", st, {200})
    check("取消静默后被清除（silenced=false）", 200 if cleared else 0, {200})

    # 未登记路由：已登录后应落到 404 兜底（证明关卡确实放行并走到底）
    st, _ = c.get("/api/definitely-not-registered")
    check("GET /api/definitely-not-registered （已登录→404 兜底）", st, {404})

    # 登出后会话失效，受保护路由重新被拦
    st, _ = c.post("/api/logout", b"")
    check("POST /api/logout （需登录）", st, {200})
    st, _ = c.get("/api/status")
    check("GET /api/status （登出后重新被拦）", st, {401})


# ---------------------------------------------------------------- Modbus 域
def modbus_read(start=0, qty=8, unit=MODBUS_UNIT, tid=0x0001):
    """真发一条 Modbus TCP「读保持寄存器」(0x03) 请求。

    返回 (MBAP 头字典, 寄存器列表, 原始响应字节)。响应不足 9 字节时头/寄存器为 None，
    由调用方判定失败（不在这里抛异常，便于把失败原因打出来）。
    """
    req = struct.pack("!HHHBBHH", tid, 0, 6, unit, 0x03, start, qty)  # MBAP + PDU
    with socket.create_connection(("127.0.0.1", MODBUS_PORT), timeout=5.0) as s:
        s.sendall(req)  # 发送请求
        raw = s.recv(2048)  # 读响应（一条完整帧）
    if len(raw) < 9:  # 不足最小异常响应长度
        return None, None, raw
    rtid, pid, length, runit, func, byte_count = struct.unpack("!HHHBBB", raw[:9])
    # 异常响应（func|0x80）没有数据体：此时 raw[8] 是**异常码**而非字节数，
    # 不能拿去算寄存器个数（曾因此把 0x02 当成"2 字节数据"而 struct.error 崩掉）。
    if func & 0x80:  # 异常响应
        return ({"tid": rtid, "pid": pid, "length": length, "unit": runit,
                 "func": func & 0x7F, "exc": raw[8], "byte_count": 0}, [], raw)
    regs = list(struct.unpack("!" + "H" * (byte_count // 2), raw[9:9 + byte_count])) \
        if (byte_count and len(raw) >= 9 + byte_count) else []
    return ({"tid": rtid, "pid": pid, "length": length, "unit": runit,
             "func": func, "byte_count": byte_count}, regs, raw)


def test_modbus_domain(c):
    """验证 P3 拆分后 Modbus 域仍能真正服务，且**面板侧读到的是 modbus 模块那一份状态**。

    为什么必须真发请求：单测只能证明"函数搬到了 modbus.py"，证明不了
    「Handler 的调用点改对了」「域外读取点指向了真正的所有者」——
    后者一旦漏改，表现是面板数字永远 0（不报错），只有真实请求能覆盖。
    """
    print("\n--- Modbus 域（P3 抽到 modbus.py）---", flush=True)

    # ---- 1. 真连一次，读 8 个保持寄存器（时间寄存器）----
    hdr = regs = None
    try:
        hdr, regs, raw = modbus_read(start=0, qty=8)
    except Exception as e:  # 连接失败（端口没起/被拒）
        raw = str(e).encode("utf-8")
    ok = bool(hdr) and hdr["func"] == 0x03 and hdr["unit"] == MODBUS_UNIT \
        and hdr["byte_count"] == 16
    check("Modbus TCP 读保持寄存器 0x03（8 寄存器 / 16 字节）", 200 if ok else 0, {200},
          detail="响应 %d 字节" % len(raw) if raw else "")

    if ok:
        # ---- 2. 时值合法性：年/月/日/时/分/秒/毫秒/星期 ----
        y, mo, d, h, mi, sec, ms, wd = regs[:8]
        exp_year = (datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(hours=DISPLAY_TZ_HOURS)).year
        sane = (y == exp_year and 1 <= mo <= 12 and 1 <= d <= 31 and 0 <= h <= 23
                and 0 <= mi <= 59 and 0 <= sec <= 59 and 0 <= ms <= 999 and 1 <= wd <= 7)
        check("寄存器时值合法（年份=显示时区当前年）", 200 if sane else 0, {200},
              detail="%d-%02d-%02d %02d:%02d:%02d.%03d 星期%d" % (y, mo, d, h, mi, sec, ms, wd))

        # ---- 3. 告警/状态寄存器（+8~+11）----
        hdr2, regs2, _ = modbus_read(start=8, qty=4)
        ok3 = bool(hdr2) and hdr2["byte_count"] == 8 and len(regs2) == 4
        check("读告警/状态寄存器 +8~+11（4 寄存器）", 200 if ok3 else 0, {200},
              detail=("状态字=0x%04X 状态码=%d" % (regs2[0], regs2[3])) if ok3 else "")

        # ---- 4. 越界地址必须走异常分支（证明地址校验没有被搬丢）----
        _, _, raw4 = modbus_read(start=100, qty=8)
        exc_ok = len(raw4) >= 9 and raw4[7] == 0x83 and raw4[8] == 0x02
        check("越界地址返回异常 0x02（非法数据地址）", 200 if exc_ok else 0, {200})

    # ---- 5. 面板侧的 modbus 统计必须来自 modbus 模块 ----
    st, body = c.get("/api/status")
    ok5, detail5 = False, ""
    try:
        mb = json.loads(body.decode("utf-8"))["modbus"]
        ok5 = bool(mb["enabled"]) and bool(mb["bound"]) \
            and mb["requests"] >= 1 and mb["clients"] >= 1
        detail5 = "enabled=%s bound=%s requests=%s clients=%s online=%s" % (
            mb["enabled"], mb["bound"], mb["requests"], mb["clients"], mb["online_clients"])
    except Exception as e:  # 兜底：结构不符即失败
        detail5 = str(e)[:70]
    check("GET /api/status 的 modbus 统计来自 modbus 模块（requests>=1）",
          200 if ok5 else 0, {200}, detail=detail5)

    # ---- 6. 客户端列表（读 _modbus_clients / _modbus_active_conns）----
    st, body = c.get("/api/modbus-clients")
    ok6 = False
    try:
        rows = json.loads(body.decode("utf-8"))
        ok6 = isinstance(rows, list) and any(r.get("ip") == "127.0.0.1" for r in rows)
    except Exception:  # 兜底
        ok6 = False
    check("GET /api/modbus-clients 含本机客户端 127.0.0.1", 200 if ok6 else 0, {200},
          detail=body.decode("utf-8", "ignore")[:70])

    # ---- 7. Prometheus 计数（_modbus_requests_total 随域下沉）----
    st, body = c.get("/metrics")
    txt = body.decode("utf-8", "ignore")
    val = None
    for ln in txt.splitlines():
        if ln.startswith("modbus_requests_total "):
            val = int(float(ln.split()[1]))
    check("GET /metrics 含 modbus_requests_total 且 >=1",
          200 if (st == 200 and (val or 0) >= 1) else 0, {200},
          detail="modbus_requests_total=%s" % val)


def wait_modbus(timeout=15.0):
    """等 Modbus TCP 端口可用。

    服务端在独立线程里启动 Modbus，可能略晚于 HTTP 就绪；不等的话第一条
    Modbus 请求会因连接被拒而失败，看起来像"拆分把功能拆坏了"。
    """
    t0 = time.time()  # 起始时刻
    while time.time() - t0 < timeout:  # 遍历循环处理集合元素
        try:  # 开启异常捕获块，保护易错代码
            with socket.create_connection(("127.0.0.1", MODBUS_PORT), timeout=1.0):
                return True  # 端口已可连接
        except OSError:  # 尚未监听
            time.sleep(0.3)  # 线程休眠指定秒数
    return False  # 超时


def main():
    write_config()  # 准备临时配置
    logf = open(os.path.join(WORK, "server.log"), "wb", buffering=0)  # 服务端日志
    # 启动被测服务端。--test 与 clock_source=local 保证绝不校正本机时钟。
    proc = subprocess.Popen(  # 创建子进程
        [sys.executable, "-u", SRC, "--test", "--no-license-check",
         "--config", CFG, "--http-port", str(HTTP_PORT), "--ntp-port", str(NTP_PORT)],
        cwd=os.path.join(ROOT, "01_系统源码"), stdout=logf, stderr=subprocess.STDOUT)
    print("[run] 服务端 PID=%d，等待 :%d 就绪…" % (proc.pid, HTTP_PORT), flush=True)

    try:
        if not wait_ready(proc):  # 等就绪
            print("[run] 启动失败，日志尾部：", flush=True)
            with open(os.path.join(WORK, "server.log"), "rb") as f:
                print(f.read()[-1500:].decode("utf-8", "ignore"), flush=True)
            return 1
        print("[run] 就绪，开始验证\n", flush=True)
        test_anonymous()  # 匿名矩阵
        test_authed()  # 登录后矩阵
        # ---- Modbus 域验证：需要已登录会话（/api/status、/api/modbus-clients 均需登录）----
        print("[run] 等待 Modbus TCP :%d …" % MODBUS_PORT, flush=True)
        if not wait_modbus():
            check("Modbus TCP 端口 %d 在超时内监听" % MODBUS_PORT, 0, {200},
                  detail="端口未监听（服务未启动或被占用）")
        else:
            c = Client()  # 独立会话
            st, _ = c.login()  # 重新登录（test_authed 结束时已登出）
            if st != 200:
                check("Modbus 域验证前重新登录", st, {200})
            else:
                test_modbus_domain(c)
    finally:
        try:
            proc.terminate()  # 停止服务端
            proc.wait(timeout=8)  # 等待退出
        except Exception:  # 兜底：单个组件异常不应该让主流程崩掉
            try:
                proc.kill()  # 强制结束
            except Exception:  # 兜底：单个组件异常不应该让主流程崩掉
                pass  # best-effort 清理：终止/强杀失败已无挽回手段，仅保证主流程不崩
        logf.close()  # 关闭日志句柄

    failed = [r for r in RESULTS if not r[0]]  # 失败清单
    print("\n===== 结果：%d 通过 / %d 失败 =====" % (len(RESULTS) - len(failed), len(failed)), flush=True)
    for _, name, got, expect, _ in failed:  # 遍历循环处理集合元素
        print("  FAIL %-52s got=%s expect=%s" % (name, got, "/".join(str(e) for e in expect)), flush=True)
    return 1 if failed else 0  # 返回结果给调用方


if __name__ == "__main__":
    sys.exit(main())
