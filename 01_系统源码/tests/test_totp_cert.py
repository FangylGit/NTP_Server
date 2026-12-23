# -*- coding: utf-8 -*-
"""双因素认证 TOTP（P2-13）与 HTTPS 证书管理（P2-12）单元测试。

覆盖这几件"看着像能用、其实静默出错"的事：
  1) TOTP 算法必须与认证器 App 逐位一致 —— 用 **RFC 6238 官方测试向量**校验，
     算错一位的表现是"扫了码但码永远不对"，现场只会怀疑手机而不是代码；
  2) 防重放：同一 30 秒窗口内的码不能复用（肩窥/截获后可重用的码等于没有第二因子）；
  3) 密钥绝不出库：状态接口不得回显 secret；
  4) 证书上传必须校验"证书与私钥配套" —— 不校验就落盘，下次启动面板直接起不来；
  5) 自动生成在缺依赖（打包后的精简运行时）时必须明确报错，而不是假成功。
"""
import os
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402
import storage  # noqa: E402
import webauth  # noqa: E402

# RFC 6238 附录 B 的官方测试密钥（ASCII "12345678901234567890"）及其 base32 形式
_RFC_SECRET_B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
_RFC_VECTORS = [
    (59, "287082"),
    (1111111109, "081804"),
    (1111111111, "050471"),
    (1234567890, "005924"),
    (2000000000, "279037"),
    (20000000000, "353130"),
]


@pytest.fixture()
def tmp_db():
    """真建临时库（TOTP 记录要真读写），用完还原连接与配置。"""
    ns.cfg = dict(ns.DEFAULTS)
    saved_db = storage._db
    saved_path = ns.cfg.get("db_path")
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "ntp.db")
        ns.cfg["log_dir"] = td
        storage.init_db()
        try:
            yield
        finally:
            try:
                if storage._db is not None and storage._db is not saved_db:
                    storage._db.close()
            except Exception:
                pass
            storage._db = saved_db
            ns.cfg["db_path"] = saved_path


# ======================================================================
# TOTP 算法
# ======================================================================

def test_base32_roundtrip():
    """base32 编解码自洽（认证器 App 只认 base32 密钥）。"""
    for raw in (b"", b"\x00", b"12345678901234567890", os.urandom(20)):
        assert webauth._b32_decode(webauth._b32_encode(raw)) == raw


def test_totp_rfc6238_official_vectors():
    """与 RFC 6238 官方测试向量逐位一致 —— 这是"认得出来"的唯一硬判据。"""
    for ts, expect in _RFC_VECTORS:
        got = webauth.totp_code(_RFC_SECRET_B32, ts=ts)
        assert got == expect, f"T={ts} 期望 {expect} 实得 {got}（算法与认证器不一致）"


def test_totp_generated_secret_is_usable():
    """生成的密钥必须是合法 base32 且能算码（20 字节 = 32 个 base32 字符）。"""
    s = webauth.totp_generate_secret()
    assert len(s) == 32 and set(s) <= set(webauth._TOTP_B32_ALPHABET)
    code = webauth.totp_code(s, ts=1700000000)
    assert len(code) == 6 and code.isdigit()


def test_totp_verify_window_and_rejects_garbage():
    """校验允许 ±1 步长的漂移；非数字/空/错码一律拒绝。"""
    s = webauth.totp_generate_secret()
    now = 1700000000.0
    cur = webauth.totp_code(s, ts=now)
    assert webauth.totp_verify(s, cur, ts=now) is True
    assert webauth.totp_verify(s, webauth.totp_code(s, ts=now + 30), ts=now) is True   # 手机快 30s
    assert webauth.totp_verify(s, webauth.totp_code(s, ts=now - 30), ts=now) is True   # 手机慢 30s
    assert webauth.totp_verify(s, webauth.totp_code(s, ts=now + 300), ts=now) is False  # 差 5 分钟
    assert webauth.totp_verify(s, "", ts=now) is False
    assert webauth.totp_verify(s, "abcdef", ts=now) is False
    assert webauth.totp_verify("", cur, ts=now) is False


def test_totp_uri_format():
    """otpauth URI 必须带 secret/issuer/算法/位数/周期（认证器据此配置）。"""
    uri = webauth.totp_uri("ABCDEF234567", "alice")
    assert uri.startswith("otpauth://totp/")
    assert "secret=ABCDEF234567" in uri
    assert "issuer=" in uri and "algorithm=SHA1" in uri
    assert "digits=6" in uri and "period=30" in uri
    assert "alice" in uri


# ======================================================================
# TOTP 记录与绑定流程
# ======================================================================

def test_totp_setup_confirm_disable_flow(tmp_db):
    """绑定三步：begin（写密钥但不启用）→ confirm（用一次码确认）→ disable。"""
    assert webauth.totp_status("admin")["enabled"] is False
    assert webauth.totp_required("admin") is False

    res = webauth.totp_begin_setup("admin")
    assert res["ok"] is True and res["secret"] and res["uri"].startswith("otpauth://")
    # 关键：仅 begin 之后不得就算启用（否则用户没扫码成功就把自己锁在门外）
    assert webauth.totp_required("admin") is False
    assert webauth.totp_status("admin")["has_secret"] is True

    # 错误的码不能确认
    assert webauth.totp_confirm("admin", "000000")["ok"] is False
    assert webauth.totp_required("admin") is False

    good = webauth.totp_code(res["secret"])
    assert webauth.totp_confirm("admin", good)["ok"] is True
    assert webauth.totp_required("admin") is True

    assert webauth.totp_disable("admin")["ok"] is True
    assert webauth.totp_required("admin") is False
    assert webauth.totp_disable("admin")["ok"] is False  # 再关一次返回 False，不抛异常


def test_totp_confirm_without_begin_fails(tmp_db):
    """没先 begin 就 confirm：明确失败。"""
    r = webauth.totp_confirm("nobody", "123456")
    assert r["ok"] is False and "绑定" in r["message"]


def test_totp_status_never_leaks_secret(tmp_db):
    """状态接口绝不能回显密钥（密钥出库就等于第二因子失效）。"""
    res = webauth.totp_begin_setup("bob")
    st = webauth.totp_status("bob")
    assert res["secret"] not in repr(st), "状态字典里出现了 TOTP 密钥"
    for k in ("username", "enabled", "has_secret", "issuer", "digits", "period"):
        assert k in st


def test_totp_replay_is_rejected(tmp_db):
    """防重放：同一个码成功一次后，本窗口内再次使用必须失败。"""
    res = webauth.totp_begin_setup("carol")
    secret = res["secret"]
    code = webauth.totp_code(secret)
    assert webauth.totp_confirm("carol", code)["ok"] is True
    assert webauth.totp_required("carol") is True
    # 刚才用于 confirm 的那个码已消耗（步号已记录），立即复用必须被拒
    assert webauth.totp_check("carol", code) is False, "同一个码被允许重复使用（存在重放风险）"


def test_totp_check_passes_when_not_enabled(tmp_db):
    """未启用双因素时校验视为通过（调用方应先问 totp_required）。"""
    assert webauth.totp_check("dave", "") is True


def test_totp_works_for_builtin_admin_not_in_users_table(tmp_db):
    """核心设计点：**引导管理员不在 users 表**，也必须能启用双因素。

    这正是把 TOTP 密钥放进独立表 user_totp 的原因：库损坏后仍可登录的那个
    最该被保护的账号，不能因为"不在 users 表"而永远无法上第二因子。
    """
    assert webauth.get_user("admin") is None, "前置假设不成立：admin 不应在 users 表里"
    res = webauth.totp_begin_setup("admin")
    assert res["ok"] is True
    assert webauth.totp_confirm("admin", webauth.totp_code(res["secret"]))["ok"] is True
    assert webauth.totp_required("admin") is True


# ======================================================================
# HTTPS 证书管理
# ======================================================================

def _make_selfsigned(cn="test.local", days=30):
    """用 cryptography 造一对自签证书/私钥；缺库则跳过用例。"""
    pytest.importorskip("cryptography")
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert_pem, key_pem


@pytest.fixture()
def cert_env(tmp_path):
    """把 TLS 证书/私钥路径指向临时目录，用完还原配置。"""
    saved = ns.cfg
    old_totp = saved.get("http_tls_cert")
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["log_dir"] = str(tmp_path)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["http_tls_cert"] = str(tmp_path / "server.crt")
    ns.cfg["http_tls_key"] = str(tmp_path / "server.key")
    try:
        yield tmp_path
    finally:
        ns.cfg = saved
        del old_totp


def test_cert_info_when_missing(cert_env):
    """证书不存在时：返回结构完整、不抛异常，days_left 为 None。"""
    info = webauth.cert_info()
    assert info["cert"]["exists"] is False
    assert info["days_left"] is None
    assert "generate_available" in info


def test_cert_upload_rejects_mismatched_pair(cert_env):
    """证书与私钥不配套必须被拒 —— 否则落盘后下次启动面板直接起不来。"""
    cert1, _k1 = _make_selfsigned("a.local")
    _c2, key2 = _make_selfsigned("b.local")
    r = webauth.api_cert_upload(cert1, key2)
    assert r["ok"] is False, "不配套的证书/私钥居然通过校验"
    assert not os.path.exists(ns.cfg["http_tls_cert"]), "校验失败却仍然写盘（危险）"


def test_cert_upload_and_parse(cert_env):
    """正常上传：写盘、可解析、剩余天数正确、识别为自签，并备份旧证书。"""
    cert, key = _make_selfsigned("panel.local", days=30)
    r = webauth.api_cert_upload(cert, key)
    assert r["ok"] is True, r
    assert os.path.isfile(ns.cfg["http_tls_cert"]) and os.path.isfile(ns.cfg["http_tls_key"])
    info = webauth.cert_info()
    assert info["cert"]["parsed"] is True
    assert info["common_name"] == "panel.local"
    assert info["self_signed"] is True
    assert 27 <= info["days_left"] <= 30, info["days_left"]

    # 再传一次：旧文件必须被备份（否则替换错了无从回退）
    cert2, key2 = _make_selfsigned("panel2.local", days=10)
    r2 = webauth.api_cert_upload(cert2, key2)
    assert r2["ok"] is True
    assert r2["backup"], "替换证书时未备份旧文件"
    for b in r2["backup"].values():
        assert os.path.isfile(b)
    assert webauth.cert_info()["common_name"] == "panel2.local"


def test_cert_expiring_soon_flag(cert_env):
    """临期证书必须被标出来（现场最容易踩的坑：到期了没人知道）。"""
    cert, key = _make_selfsigned("soon.local", days=5)
    assert webauth.api_cert_upload(cert, key)["ok"] is True
    info = webauth.cert_info()
    assert info["expiring_soon"] is True


def test_cert_upload_requires_both_files(cert_env):
    """只给证书不给私钥：明确拒绝。"""
    cert, _key = _make_selfsigned()
    r = webauth.api_cert_upload(cert, b"")
    assert r["ok"] is False and "私钥" in r["message"]


def test_cert_generate_unavailable_message(cert_env, monkeypatch):
    """缺 cryptography 时必须明确报错并给出替代方案（不做假成功）。"""
    monkeypatch.setattr(webauth, "_cert_generate_available", lambda: False)
    r = webauth.api_cert_generate("x.local", 30)
    assert r["ok"] is False
    assert "上传" in r["message"], f"未给出替代方案：{r['message']}"


def test_cert_generate_and_san_present(cert_env):
    """生成自签证书：必须带 SAN（现代浏览器只看 SAN，不看 CN）。"""
    pytest.importorskip("cryptography")
    r = webauth.api_cert_generate("ntp.local", 90)
    assert r["ok"] is True, r
    info = webauth.cert_info()
    assert info["common_name"] == "ntp.local"
    assert info["cert"]["subjectAltName"], "自签证书缺少 SAN（浏览器会一直报不受信任）"
    names = str(info["cert"]["subjectAltName"])
    assert "ntp.local" in names and "127.0.0.1" in names


# ---------------------------------------------------------------------------
# TLS 回落不得"静默、且不得谎报协议"
#
# 历史缺陷：_ensure_tls_cert() 失败后只返回 None，web.py 静默回落 HTTP，而
# panel_scheme() 又只按配置开关返回 "https" —— 于是启动日志打印一个打不开的
# https:// 激活地址，现场照着访问必失败，全程无告警。下面三条把该行为锁死。
# 注意：这组用例刻意**不依赖 cryptography**（用"配置的证书文件不存在"触发回落），
# 因此在精简打包运行时同样有效。
# ---------------------------------------------------------------------------

def test_panel_scheme_is_https_when_tls_enabled_and_no_fallback(cert_env):
    """配置启用 HTTPS 且没有回落记录时，panel_scheme() 必须是 https。"""
    webauth._set_tls_fallback("")  # 从上一条用例可能残留的状态中恢复
    ns.cfg["http_tls_enabled"] = True
    assert webauth.panel_scheme() == "https"


def test_panel_scheme_reports_http_after_cert_failure(cert_env):
    """证书准备失败后，panel_scheme() 必须如实返回 http —— 不能只看配置开关。

    这是"启动日志打印打不开的 https:// 地址"的直接成因，属必须锁死的回归点。
    """
    try:
        ns.cfg["http_tls_enabled"] = True
        # cert_env 把证书路径指向 tmp_path 下不存在的文件 —— 触发准备失败
        assert webauth._ensure_tls_cert() is None, "证书文件缺失时应返回 None"
        assert webauth.tls_fallback_reason(), "失败时必须记录回落原因，供日志与面板显示"
        assert webauth.panel_scheme() == "http", (
            "已启用 HTTPS 但证书不可用，panel_scheme() 仍返回 https —— "
            "会让启动日志给出打不开的地址（现场照着访问必失败）"
        )
    finally:
        webauth._set_tls_fallback("")  # 还原本域状态，避免污染后续用例


def test_cert_info_exposes_actual_scheme_and_reason(cert_env):
    """cert_info() 必须同时给出"想要的"(tls_enabled) 与"实际的"(tls_actual)。

    只回 tls_enabled 会让用户在回落成明文后仍以为在用 HTTPS。
    """
    try:
        ns.cfg["http_tls_enabled"] = True
        webauth._ensure_tls_cert()  # 触发失败
        info = webauth.cert_info()
        assert info["tls_enabled"] is True, "用户确实要求 HTTPS"
        assert info["tls_actual"] == "http", "实际跑的是 HTTP，必须如实暴露"
        assert info["tls_fallback_reason"], "必须带回落原因，否则用户无从排查"
    finally:
        webauth._set_tls_fallback("")
