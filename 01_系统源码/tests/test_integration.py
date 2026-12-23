# -*- coding: utf-8 -*-
"""端到端集成测试：真实端口启动服务，验证 NTP / Modbus / HTTP 全链路。

测试策略：
- 使用独立高位端口（39123/38080/39501），避免与已部署实例冲突
- clock_source=local，不依赖外网上游（保证离线可跑）
- 直接置 _activated=True 跳过授权流程（授权逻辑由 test_license.py 覆盖）
"""
import json  # 导入 json 模块供本程序使用
import os  # 导入 os 模块供本程序使用
import socket  # 导入 socket 模块供本程序使用
import struct  # 导入 struct 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import threading  # 导入 threading 模块供本程序使用
import time  # 导入 time 模块供本程序使用
import urllib.error  # 捕获 HTTP 错误状态码
import urllib.parse  # 表单编码（扩展配置保存）
import urllib.request  # 导入 urllib.request 模块供本程序使用

import pytest  # 导入 pytest 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import webauth  # 域模块：符号已从主模块搬到这里
import storage  # 域模块：符号已从主模块搬到这里
import licensing  # 域模块：符号已从主模块搬到这里
import ntp_udp  # NTP 授时域（P3 拆分后：协议/ACL/worker 域状态与函数的真正所有者）
import modbus  # Modbus 域（P3 拆分后：域状态/函数的真正所有者）
import web  # Web 面板服务器域：http_loop / Handler 的真正所有者（P3 拆分后）

# 测试端口（高位，避开常见占用）
T_NTP_PORT = 39123  # NTP UDP 测试端口
T_HTTP_PORT = 38080  # HTTP 面板测试端口
T_MODBUS_PORT = 39501  # Modbus TCP 测试端口


def _wait_port(port: int, proto: str = "tcp", timeout: float = 8.0) -> bool:
    """等待端口开始监听（服务线程异步启动，需轮询等待）"""
    deadline = time.time() + timeout  # 设置/更新变量值
    while time.time() < deadline:  # 条件为真时持续循环
        try:  # 开启异常捕获块，保护易错代码
            if proto == "tcp":  # 条件判断：条件成立时执行
                s = socket.create_connection(("127.0.0.1", port), timeout=0.5)  # 设置/更新变量值
                s.close()  # 关闭套接字或文件
            else:  # UDP：发送探测包看是否有响应
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
                s.settimeout(0.5)  # 设置套接字超时
                pkt = bytearray(48)  # 设置/更新变量值
                pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3（客户端）
                s.sendto(bytes(pkt), ("127.0.0.1", port))  # 发送探测包
                s.recvfrom(48)  # 等待响应
                s.close()  # 关闭套接字或文件
            return True  # 返回结果给调用方
        except OSError:  # 捕获异常，防止程序中断并记录
            time.sleep(0.2)  # 未就绪，稍候重试
    return False  # 返回结果给调用方


@pytest.fixture(scope="module")
def running_server():
    """模块级夹具：以测试配置启动 NTP/Modbus/HTTP 三个服务线程。"""
    # ---- 保存原状态 ----
    old_cfg = dict(ns.cfg)  # 保存原配置
    old_activated = licensing._activated  # 保存原激活状态
    old_in_grace = licensing._in_grace  # 保存原试用期状态

    # ---- 配置测试环境 ----
    tmp = tempfile.mkdtemp(prefix="ntp_itest_")  # 临时目录（日志/数据库）
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns.cfg.update({  # 设置/更新变量值
        "ntp_port": T_NTP_PORT,
        "http_port": T_HTTP_PORT,
        "bind_addr": "127.0.0.1",
        "clock_source": "local",      # 本地时钟直出，不依赖外网上游
        "modbus_enabled": True,
        "modbus_port": T_MODBUS_PORT,
        "modbus_unit_id": 2,
        "modbus_base_addr": 0,
        "log_dir": tmp,
        "db_path": os.path.join(tmp, "test.db"),
        "alarm_file": "",
        "alarm_webhook": "",
        "admin_user": "admin",
        "admin_password": "TestPass123",  # 非默认密码，避免触发强制改密
        "metrics_enabled": True,
        "http_tls_enabled": False,  # 单测环境无真实证书，显式回落 HTTP（出厂默认已关闭 HTTPS）
    })
    licensing._activated = True  # 跳过授权流程（授权逻辑由单元测试覆盖）
    licensing._in_grace = False  # 非试用期
    ns._running = True  # 确保运行标志为真
    ns._time_offset = 0.0  # 偏移归零

    storage.init_db()  # 初始化测试数据库
    webauth.init_auth()  # 从测试配置计算管理员密码哈希（登录流程依赖 _password_hash）

    # ---- 启动服务线程（daemon，随 pytest 进程退出自动回收）----
    threading.Thread(target=ntp_udp.ntp_server_loop, daemon=True).start()  # NTP UDP 服务
    threading.Thread(target=modbus.modbus_server_loop, daemon=True).start()  # Modbus TCP 服务
    threading.Thread(target=web.http_loop, daemon=True).start()  # HTTP 面板（Web 域：http_loop 已搬到 web.py）

    # ---- 等待端口就绪 ----
    assert _wait_port(T_NTP_PORT, "udp"), "NTP UDP 端口未在预期时间内监听"
    assert _wait_port(T_HTTP_PORT, "tcp"), "HTTP 端口未在预期时间内监听"
    assert _wait_port(T_MODBUS_PORT, "tcp"), "Modbus 端口未在预期时间内监听"

    yield  # 运行测试

    # ---- 恢复原状态 ----
    ns.cfg = old_cfg  # 恢复原配置
    licensing._activated = old_activated  # 恢复原激活状态
    licensing._in_grace = old_in_grace  # 恢复原试用期状态


# ---------- NTP 协议链路 ----------

def test_e2e_ntp_request_response(running_server):
    """NTP 客户端请求应收到合法的服务器响应报文。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 设置/更新变量值
    s.settimeout(3.0)  # 设置套接字超时
    pkt = bytearray(48)  # 设置/更新变量值
    pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3
    # 填充客户端发送时间戳（Transmit Timestamp）
    ntp_ts = time.time() + ns.NTP_EPOCH  # 设置/更新变量值
    struct.pack_into("!II", pkt, 40, int(ntp_ts), int((ntp_ts % 1) * 2 ** 32))  # 设置/更新变量值
    s.sendto(bytes(pkt), ("127.0.0.1", T_NTP_PORT))  # 发送请求
    data, _ = s.recvfrom(48)  # 接收响应
    s.close()  # 关闭套接字或文件

    assert len(data) == 48  # 响应必须是 48 字节
    mode = data[0] & 0x07  # 响应模式字段
    assert mode == 4  # 必须是服务器模式（Mode=4）
    assert data[1] == int(ns.cfg["stratum"])  # 层级与配置一致
    # Origin Timestamp 应回显客户端发送时间戳
    assert data[24:32] == pkt[40:48]  # 回显校验
    # Receive / Transmit Timestamp 应非零
    assert data[32:40] != b"\x00" * 8  # 接收时间戳非零
    assert data[40:48] != b"\x00" * 8  # 发送时间戳非零


# ---------- Modbus TCP 链路 ----------

def test_e2e_modbus_read_time_registers(running_server):
    """Modbus FC03 读取时间寄存器应返回合法日期时间。"""
    s = socket.create_connection(("127.0.0.1", T_MODBUS_PORT), timeout=3.0)  # 设置/更新变量值
    # MBAP(7) + PDU(5)：事务1, 协议0, 长度6, Unit2, FC03, 起始0, 数量8
    req = struct.pack("!HHHBBHH", 1, 0, 6, 2, 3, 0, 8)  # 设置/更新变量值
    s.sendall(req)  # 发送请求
    resp = s.recv(260)  # 接收响应
    s.close()  # 关闭套接字或文件

    assert len(resp) >= 9 + 16  # MBAP 9 + 至少 16 字节数据
    assert resp[7] == 3  # 功能码回显 03
    byte_count = resp[8]  # 数据字节数
    assert byte_count == 16  # 8 个寄存器 = 16 字节
    regs = struct.unpack("!8H", resp[9:9 + 16])  # 解析 8 个寄存器
    year, month, day, hour, minute, second = regs[:6]  # 解包日期时间
    assert year >= 2026  # 年份合理
    assert 1 <= month <= 12  # 月份合法
    assert 1 <= day <= 31  # 日期合法
    assert hour <= 23 and minute <= 59 and second <= 60  # 时分秒合法


# ---------- HTTP 面板链路 ----------

def _http_get(path: str, cookie: str = "") -> tuple:
    """发送 HTTP GET 请求，返回 (状态码, 响应体字节)"""
    req = urllib.request.Request(f"http://127.0.0.1:{T_HTTP_PORT}{path}")  # 设置/更新变量值
    if cookie:  # 条件判断：条件成立时执行
        req.add_header("Cookie", cookie)  # 携带会话 Cookie
    try:  # 开启异常捕获块，保护易错代码
        with urllib.request.urlopen(req, timeout=3.0) as r:  # 使用上下文管理器自动管理资源
            return r.status, r.read()  # 返回结果给调用方
    except urllib.error.HTTPError as e:  # 捕获 HTTP 错误状态码
        return e.code, e.read()  # 返回结果给调用方


def test_e2e_http_public_machine_code(running_server):
    """公开的机器码接口应返回机器码与激活状态。"""
    status, body = _http_get("/api/machine-code")  # 设置/更新变量值
    assert status == 200  # 状态码 200
    data = json.loads(body)  # 解析 JSON
    assert "machine_code" in data  # 包含机器码
    assert data["activated"] is True  # 夹具已置激活


def test_e2e_http_metrics(running_server):
    """/metrics 应返回 Prometheus 文本格式指标。"""
    status, body = _http_get("/metrics")  # 设置/更新变量值
    assert status == 200  # 状态码 200
    text = body.decode("utf-8")  # 解码文本
    assert "ntp_time_offset_ms" in text  # 包含核心指标
    assert "ntp_requests_total" in text  # 包含请求计数


def test_e2e_http_login_and_status(running_server):
    """登录后应能访问受保护的状态接口（会话 Cookie 全流程）。"""
    # 1. 登录
    body = "username=admin&password=TestPass123".encode("utf-8")  # 设置/更新变量值
    req = urllib.request.Request(  # 设置/更新变量值
        f"http://127.0.0.1:{T_HTTP_PORT}/api/login", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT})
    with urllib.request.urlopen(req, timeout=3.0) as r:  # 使用上下文管理器自动管理资源
        login_resp = json.loads(r.read())  # 解析登录响应
        cookie = r.headers.get("Set-Cookie", "").split(";")[0]  # 提取会话 Cookie
    assert login_resp.get("ok") is True  # 登录成功
    assert cookie.startswith("ntp_session=")  # 返回了会话 Cookie

    # 2. 携带 Cookie 访问受保护接口
    status, body = _http_get("/api/status", cookie)  # 设置/更新变量值
    assert status == 200  # 状态码 200
    data = json.loads(body)  # 解析 JSON
    assert "version" in data  # 包含版本号
    assert data["clock_source"] == "local"  # 时钟源与测试配置一致

    # 3. 不带 Cookie 应被拒绝
    status, _ = _http_get("/api/status")  # 设置/更新变量值
    assert status == 401  # 未登录返回 401


def test_e2e_http_write_api_requires_auth(running_server):
    """敏感写接口（改配置）未登录必须返回 401（安全回归测试）。"""
    body = b"clock_step_threshold=0.9"  # 设置/更新变量值
    status = None  # 设置/更新变量值
    for _ in range(3):  # 连接被拒时重试（全量运行下服务线程可能瞬时不可达）
        req = urllib.request.Request(  # 设置/更新变量值
            f"http://127.0.0.1:{T_HTTP_PORT}/api/config", data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT})
        try:  # 开启异常捕获块，保护易错代码
            with urllib.request.urlopen(req, timeout=3.0) as r:  # 使用上下文管理器自动管理资源
                status = r.status  # 设置/更新变量值
            break  # 成功则跳出重试循环
        except urllib.error.HTTPError as e:  # 捕获 HTTP 错误状态码
            status = e.code  # 设置/更新变量值
            break  # 得到 HTTP 响应（含 401）即成功
        except (urllib.error.URLError, ConnectionError, OSError):  # 捕获连接层错误
            assert _wait_port(T_HTTP_PORT, "tcp", timeout=5.0), "HTTP 端口不可达"  # 重新等待端口就绪后重试
    assert status == 401  # 未登录的写请求必须被拒绝


def test_e2e_offset_history_api(running_server):
    """偏差历史接口返回对象：points 为数据点数组、summary 为窗口摘要（无数据时为空/零）。"""
    cookie = _login_cookie()
    status, body = _http_get("/api/offset-history?range=1h", cookie)  # 设置/更新变量值
    assert status == 200  # 状态码 200
    data = json.loads(body)
    assert isinstance(data, dict), "v1.5.0 起返回对象（含阈值与窗口元信息）"
    assert isinstance(data["points"], list)  # 数据点数组（可为空）
    assert data["range"] == "1h" and data["span_s"] == 3600
    assert "threshold_ms" in data and "samples" in data["summary"]


# ---------- 扩展配置页的动态渲染链路（v1.2.15）----------

def _login_cookie():
    """登录并返回会话 Cookie（多处用例复用）。"""
    body = "username=admin&password=TestPass123".encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{T_HTTP_PORT}/api/login", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT})
    with urllib.request.urlopen(req, timeout=3.0) as r:
        return r.headers.get("Set-Cookie", "").split(";")[0]


def test_e2e_extended_config_schema_served(running_server):
    """扩展配置清单接口应返回分组与字段（面板据此动态渲染表单）。"""
    cookie = _login_cookie()
    status, body = _http_get("/api/config/schema", cookie)
    assert status == 200
    data = json.loads(body)
    assert data.get("ok") is True
    groups = data["groups"]
    assert groups, "扩展配置清单不能为空"
    titles = [g["title"] for g in groups]
    assert any("SNMP" in t for t in titles)
    assert any("多播" in t for t in titles)
    flat = {f["key"]: f for g in groups for f in g["fields"]}
    assert "snmp_port" in flat and "report_push_time" in flat and "ntp_acl_mode" in flat
    # 口令字段必须脱敏
    assert flat["report_smtp_password"]["value"] == ""
    assert flat["report_smtp_password"]["secret"] is True
    # 枚举字段带下拉选项
    assert flat["ntp_acl_mode"]["options"] == ["off", "deny", "allow"]


def test_e2e_extended_config_schema_requires_auth(running_server):
    """扩展配置清单也会带出配置值，未登录必须 401。"""
    status, _ = _http_get("/api/config/schema")
    assert status == 401


def test_e2e_extended_config_save_roundtrip(running_server):
    """经真实 HTTP 保存扩展配置项，必须写进 config.ini 并热更新内存配置。"""
    cookie = _login_cookie()
    body = urllib.parse.urlencode({
        "snmp_port": "3161", "snmp_community": "e2e-comm",
        "syslog_server": "10.9.9.9:514", "report_push_time": "06:15",
        "ntp_ipv6_enabled": "true",
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{T_HTTP_PORT}/api/config", data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie,
                 "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT})
    with urllib.request.urlopen(req, timeout=3.0) as r:
        res = json.loads(r.read())
    assert res.get("ok") is True, res
    assert res.get("need_restart") is True, "IPv6 监听改动必须提示需重启"
    assert ns.cfg["snmp_port"] == 3161
    assert ns.cfg["snmp_community"] == "e2e-comm"
    assert ns.cfg["syslog_server"] == "10.9.9.9:514"
    assert ns.cfg["report_push_time"] == "06:15"
    assert ns.cfg["ntp_ipv6_enabled"] is True
    # 回读接口必须能看到刚保存的值（面板刷新后不再显示旧值）
    _, body2 = _http_get("/api/config/schema", cookie)
    flat = {f["key"]: f for g in json.loads(body2)["groups"] for f in g["fields"]}
    assert flat["snmp_port"]["value"] == 3161
    assert flat["report_push_time"]["value"] == "06:15"
