# -*- coding: utf-8 -*-
"""授权文件（.lic）上传激活的端到端测试（v1.4.5 新增）。

背景（真实事故，v1.4.4 现场）
----------------------------
面板「授权管理 → 上传授权文件（.lic）→ 文件激活」在生产环境恒显示"网络错误"，
lic 文件本身完全合法却始终无法激活。

根因：`/api/activate` 的 multipart 分支当时用 `import cgi` 解析上传内容，而构建
解释器是 Python 3.14 —— `cgi` 自 Python 3.13 起已从标准库移除（PEP 594），该 import
必然抛 ModuleNotFoundError；异常发生在请求处理过程中，连接被直接断开，前端
`await r.json()` 解析失败，于是统一落到 catch 分支显示"网络错误"。

为什么既有防线全部漏过：
  - `py_compile` / 启动自检不报 —— import 在函数体内，只有"真的有人上传文件"才执行；
  - 单测不报 —— `/api/activate` 此前只有鉴权断言（test_route_auth.py），无功能用例；
  - 静态未定义名检查器不报 —— `import cgi` 在它眼里恰好构成"定义"，代码显得更"干净"。

本文件守住该分支：**每一种输入（合法/篡改/字段缺失）都必须返回可解析的 JSON**。
修复前这些用例全部失败（连接被断，urllib 抛 URLError），修复后全部通过。
"""
import json  # 解析响应体，验证服务端确实回了 JSON
import os  # 路径拼接
import socket  # 等待端口就绪
import tempfile  # 临时日志/数据库目录
import threading  # 后台服务线程
import time  # 轮询等待
import urllib.request  # 发起真实 HTTP 请求
from datetime import datetime, timedelta  # 构造未来到期日

import pytest  # 测试框架
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

import ntp_server as ns  # 被测主模块
import licensing  # 授权域：机器码 / 激活状态 / 保存激活信息
import license_crypto as lc  # 加解密域：生成测试用 lic（主模块只对外暴露 decrypt_license）
import modbus  # Modbus 域：激活成功后会被拉起
import web  # Web 域：http_loop 与 Handler 的所有者


@pytest.fixture(autouse=True, scope="module")
def _license_signing_keypair():
    """C1 验收：注入与出厂验签公钥配对的临时私钥，并把验签公钥临时替换为本对，
    使生成/验签闭环（产品私钥离线保管，测试不可获得，故用配对临时密钥）。"""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    orig_pub = lc._LICENSE_PUBLIC_KEY_PEM
    lc.set_signing_key(priv_pem)
    lc._LICENSE_PUBLIC_KEY_PEM = pub_pem.encode("utf-8")
    yield
    lc.set_signing_key(None)
    lc._LICENSE_PUBLIC_KEY_PEM = orig_pub

T_HTTP_PORT = 38081  # 独立高位端口，避开 test_integration 的 38080


def _wait_http(port: int, timeout: float = 8.0) -> bool:
    """轮询等待 HTTP 端口开始监听。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def _build_multipart(filename: str, content: str, boundary: str = "----NtpTestBoundary") -> bytes:
    """构造 multipart/form-data 请求体（与浏览器上传 .lic 的形态一致）。"""
    body = []
    body.append(("--" + boundary).encode("utf-8"))
    disp = 'Content-Disposition: form-data; name="license_file"; filename="%s"' % filename
    body.append(disp.encode("utf-8"))
    body.append(b"Content-Type: application/octet-stream")
    body.append(b"")
    body.append(content.encode("utf-8"))
    body.append(("--" + boundary + "--").encode("utf-8"))
    body.append(b"")
    return b"\r\n".join(body)


def _post_multipart(body: bytes, boundary: str = "----NtpTestBoundary"):
    """POST 到 /api/activate，返回 (状态码, 响应文本)。

    注意：修复前服务端会在解析中途抛异常、连接被断开，本函数会抛 URLError ——
    这正是"前端显示网络错误"的服务端侧等价物。
    """
    req = urllib.request.Request(
        "http://127.0.0.1:%d/api/activate" % T_HTTP_PORT,
        data=body,
        headers={"Content-Type": "multipart/form-data; boundary=" + boundary,
                 "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


@pytest.fixture(scope="module")
def license_server():
    """启动一台"试用期、未激活"的 HTTP 面板，用于验证授权文件激活链路。

    刻意不起 NTP / Modbus 线程：本测试只关心 HTTP 侧的解析与判定。
    激活成功路径的副作用（启动服务、写激活文件、审计日志）全部被替身函数屏蔽，
    避免测试污染开发机状态。
    """
    old_cfg = dict(ns.cfg)
    old_activated = licensing._activated
    old_in_grace = licensing._in_grace
    old_running = ns._running
    # 副作用替身（记录被调用的次数，供断言）
    calls = {"save_activation": [], "start_ntp": 0, "start_modbus": 0, "audit": []}
    real = {
        "save_activation": licensing.save_activation,
        "start_ntp_service": ns.start_ntp_service,
        "start_modbus_service": modbus.start_modbus_service,
        "audit_log": ns.audit_log,
    }

    tmp = tempfile.mkdtemp(prefix="ntp_lictest_")
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg.update({
        "http_port": T_HTTP_PORT,
        "bind_addr": "127.0.0.1",
        "clock_source": "local",
        "modbus_enabled": False,          # 本测试不需要 Modbus
        "log_dir": tmp,
        "db_path": os.path.join(tmp, "test.db"),
        "alarm_file": "",
        "alarm_webhook": "",
        "admin_user": "admin",
        "admin_password": "TestPass123",
        "activation_file": os.path.join(tmp, "activation.dat"),
        "http_tls_enabled": False,  # 单测环境无真实证书，显式回落 HTTP（出厂默认已关闭 HTTPS）
    })
    licensing._activated = False   # 现场状态：未激活（试用期）
    licensing._in_grace = True
    ns._running = True

    licensing.save_activation = lambda code, expire, *meta, **kw: calls["save_activation"].append((code, expire, meta))
    ns.start_ntp_service = lambda *a, **k: calls.__setitem__("start_ntp", calls["start_ntp"] + 1)
    modbus.start_modbus_service = lambda *a, **k: calls.__setitem__("start_modbus", calls["start_modbus"] + 1)
    ns.audit_log = lambda *a, **k: calls["audit"].append(a)

    threading.Thread(target=web.http_loop, daemon=True).start()
    assert _wait_http(T_HTTP_PORT), "HTTP 面板端口未在预期时间内监听"

    yield calls

    licensing.save_activation = real["save_activation"]
    ns.start_ntp_service = real["start_ntp_service"]
    modbus.start_modbus_service = real["start_modbus_service"]
    ns.audit_log = real["audit_log"]
    ns.cfg = old_cfg
    licensing._activated = old_activated
    licensing._in_grace = old_in_grace
    ns._running = old_running


def test_upload_valid_but_wrong_machine_returns_json(license_server):
    """合法 lic（机器码非本机）必须返回 JSON 且指明机器码不匹配。

    这条用例能同时证明三件事都通了：multipart 解析、lic 解密、机器码比对。
    """
    expire = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")
    other_machine = "DEAD-BEEF-DEAD-BEEF"
    token = lc.encrypt_license(lc.create_license_data(other_machine, expire))
    status, text = _post_multipart(_build_multipart("other.lic", token))

    assert status == 200, "响应状态异常：%s / %s" % (status, text[:200])
    data = json.loads(text)  # 修复前此处会因响应非 JSON 而失败
    assert data.get("ok") is False
    assert "机器码不匹配" in data.get("error", ""), data


def test_upload_tampered_content_returns_json_error(license_server):
    """被篡改/非法内容必须返回 JSON 提示，而不是断连。"""
    status, text = _post_multipart(_build_multipart("broken.lic", "not-a-valid-license-token"))
    assert status == 200
    data = json.loads(text)
    assert data.get("ok") is False
    assert "无效" in data.get("error", "") or "篡改" in data.get("error", ""), data


def test_upload_missing_field_returns_json_error(license_server):
    """请求体里没有 license_file 字段时，也必须回 JSON 提示。"""
    import urllib.request as _ur
    boundary = "----NtpTestNoField"
    body = ("--%s\r\n" % boundary).encode() + \
           b'Content-Disposition: form-data; name="other_field"\r\n\r\n' + \
           b"x\r\n" + ("--%s--\r\n" % boundary).encode()
    req = _ur.Request(
        "http://127.0.0.1:%d/api/activate" % T_HTTP_PORT,
        data=body,
        headers={"Content-Type": "multipart/form-data; boundary=" + boundary,
                 "Origin": "http://127.0.0.1:%d" % T_HTTP_PORT},
        method="POST",
    )
    with _ur.urlopen(req, timeout=8.0) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    assert data.get("ok") is False
    assert "license_file" in data.get("error", ""), data


def test_upload_matching_machine_activates(license_server):
    """本机机器码的合法 lic 必须激活成功，并触发服务启动与审计记录。

    这是用户实际场景的闭环验证：此前该请求会断连（前端"网络错误"）。
    """
    mc = licensing.get_machine_code()
    expire = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")
    # 授权工具生成 .lic 时可填「授权编号」「客户名称」，它们必须一并落盘，否则面板看不到
    token = lc.encrypt_license(lc.create_license_data(mc, expire, "LIC-2026-0001", "测试客户甲"))
    before = len(license_server["save_activation"])

    status, text = _post_multipart(_build_multipart("NTP_Server_%s.lic" % mc.replace("-", ""), token))
    assert status == 200
    data = json.loads(text)
    assert data.get("ok") is True, data
    assert len(license_server["save_activation"]) == before + 1, "激活信息未被保存"
    code, exp, meta = license_server["save_activation"][-1]
    assert exp == expire, "保存的到期日与 lic 不一致"
    assert meta == ("LIC-2026-0001", "测试客户甲"), "lic 里的授权编号/客户名称未传给 save_activation: %r" % (meta,)
    assert license_server["start_ntp"] >= 1, "激活成功后未拉起授时服务"
    # 审计日志写在响应发送之后，客户端可能先读到响应 —— 轮询等待，避免偶发假阳性
    deadline = time.time() + 3.0
    while time.time() < deadline and not license_server["audit"]:
        time.sleep(0.05)
    assert license_server["audit"], "激活成功未写审计日志"


def test_upload_license_without_meta_passes_empty_strings(license_server):
    """lic 里未填授权编号/客户名称时，应显式传空串（表示"文件里就是空的"），
    而不是传 None —— None 的语义是"沿用旧值"，两者不能混。"""
    mc = licensing.get_machine_code()
    expire = (datetime.now() + timedelta(days=180)).strftime("%Y-%m-%d")
    token = lc.encrypt_license(lc.create_license_data(mc, expire))

    status, text = _post_multipart(_build_multipart("plain.lic", token))
    assert status == 200
    assert json.loads(text).get("ok") is True
    _code, _exp, meta = license_server["save_activation"][-1]
    assert meta == ("", ""), "未填写时应传空串，实际: %r" % (meta,)
