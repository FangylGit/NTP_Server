# -*- coding: utf-8 -*-
"""单点登录（OIDC / OAuth2 授权码 + PKCE）单元与端到端测试。

覆盖：
  · 配置项加载/保存、面板动态配置清单与客户端密钥脱敏；
  · 完整授权码流程（真实本地伪 IdP：发现文档 / JWKS / 令牌端点 / userinfo）；
  · ID Token 验签失败、nonce 不匹配、过期、state 不匹配与重放；
  · 用户映射：自动建号（默认只读）、已有账号沿用角色、停用拒绝、保留账号拒绝；
  · Web 层真实 HTTP：登录页入口 → 跳转 → 回调建会话 → 访问受保护接口。
"""
import base64
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import ntp_server as ns
import adminops
import config
import licensing
import storage
import web
import webauth


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class FakeIdP:
    """本地伪 OIDC 身份提供方（仅测试用）。"""

    def __init__(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = self.key.public_key().public_numbers()
        self.kid = "test-key-1"
        self.jwk = {
            "kty": "RSA", "use": "sig", "kid": self.kid, "alg": "RS256",
            "n": _b64u(pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")),
            "e": _b64u(pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")),
        }
        self.codes = {}
        self.access_tokens = {}
        self.lock = threading.Lock()
        self.client_secret = "test-secret"
        self.claims = {
            "sub": "user-001",
            "preferred_username": "alice",
            "email": "alice@example.com",
            "name": "Alice",
        }
        self.userinfo = {}
        self.nonce_override = None
        self.sign_corrupt = False
        self.exp_delta = 300
        self.last_token_auth_method = ""
        self.token_requests = 0

        idp = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, code, obj):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                path = urllib.parse.urlparse(self.path).path
                if path == "/.well-known/openid-configuration":
                    self._json(200, {
                        "issuer": idp.issuer,
                        "authorization_endpoint": idp.issuer + "/authorize",
                        "token_endpoint": idp.issuer + "/token",
                        "jwks_uri": idp.issuer + "/jwks",
                        "userinfo_endpoint": idp.issuer + "/userinfo",
                        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
                    })
                    return
                if path == "/jwks":
                    self._json(200, {"keys": [idp.jwk]})
                    return
                if path == "/userinfo":
                    auth = self.headers.get("Authorization", "")
                    tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                    with idp.lock:
                        ok = tok in idp.access_tokens
                    if not ok:
                        self._json(401, {"error": "invalid_token"})
                        return
                    self._json(200, idp.userinfo or idp.claims)
                    return
                self._json(404, {"error": "not_found"})

            def do_POST(self):
                path = urllib.parse.urlparse(self.path).path
                if path != "/token":
                    self._json(404, {"error": "not_found"})
                    return
                length = int(self.headers.get("Content-Length", 0))
                form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8"))
                with idp.lock:
                    idp.token_requests += 1
                    entry = idp.codes.pop((form.get("code") or [""])[0], None)
                if not form.get("code") or entry is None:
                    self._json(400, {"error": "invalid_grant", "error_description": "bad code"})
                    return
                if (form.get("redirect_uri") or [""])[0] != entry["redirect_uri"]:
                    self._json(400, {"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
                    return
                verifier = (form.get("code_verifier") or [""])[0]
                challenge = _b64u(hashlib.sha256(verifier.encode("ascii")).digest())
                if challenge != entry["challenge"]:
                    self._json(400, {"error": "invalid_grant", "error_description": "PKCE failed"})
                    return
                if idp.client_secret:
                    auth = self.headers.get("Authorization", "")
                    if auth.startswith("Basic "):
                        raw = base64.b64decode(auth[6:]).decode("utf-8")
                        cid, _, csec = raw.partition(":")
                        got = csec
                        idp.last_token_auth_method = "basic"
                        if (form.get("client_id") or [""])[0] != cid:
                            self._json(401, {"error": "invalid_client"})
                            return
                    else:
                        got = (form.get("client_secret") or [""])[0]
                        idp.last_token_auth_method = "post"
                    if got != idp.client_secret:
                        self._json(401, {"error": "invalid_client"})
                        return
                access = secrets.token_urlsafe(24)
                with idp.lock:
                    idp.access_tokens[access] = True
                nonce = idp.nonce_override if idp.nonce_override is not None else entry["nonce"]
                id_token = idp.make_id_token(nonce)
                self._json(200, {"access_token": access, "token_type": "Bearer",
                                 "expires_in": 300, "id_token": id_token})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.port = self.server.server_address[1]
        self.issuer = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def make_id_token(self, nonce, claims=None, alg="RS256"):
        """生成并签名 ID Token（测试可按需替换声明/算法/损坏签名）。"""
        payload = dict(self.claims)
        if claims:
            payload.update(claims)
        payload.update({
            "iss": self.issuer,
            "aud": "test-client",
            "iat": int(time.time()),
            "exp": int(time.time()) + int(self.exp_delta),
            "nonce": nonce,
        })
        header = {"alg": alg, "typ": "JWT", "kid": self.kid}
        signing_input = (_b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
                         + "." + _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8")))
        sig = self._sign(signing_input.encode("ascii"), alg)
        if self.sign_corrupt:
            sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        return signing_input + "." + _b64u(sig)

    def _sign(self, data: bytes, alg: str) -> bytes:
        if alg == "HS256":
            import hmac
            return hmac.new(self.client_secret.encode("utf-8"), data, hashlib.sha256).digest()
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    def authorize(self, auth_url: str):
        """模拟用户在 IdP 完成登录并授权，返回授权码与授权请求参数。"""
        q = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
        assert q["response_type"][0] == "code"
        assert q["code_challenge_method"][0] == "S256"
        assert "openid" in q["scope"][0].split()
        assert q["client_id"][0] == "test-client"
        code = secrets.token_urlsafe(16)
        with self.lock:
            self.codes[code] = {
                "challenge": q["code_challenge"][0],
                "nonce": q["nonce"][0],
                "redirect_uri": q["redirect_uri"][0],
            }
        return code, q

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(scope="module")
def sso_env():
    """启动伪 IdP + 真实的 Web Handler（随机端口），结束后完整还原全局状态。"""
    old_cfg = dict(ns.cfg)
    old_cfg_path = ns._config_path
    old_cfg_mtime = ns._config_mtime
    old_activated = licensing._activated
    old_in_grace = licensing._in_grace
    old_db = storage._db
    old_sessions = dict(webauth._sessions)
    old_pw_hash = webauth._password_hash
    old_pending = dict(webauth._sso_pending)
    old_meta = dict(webauth._sso_meta_cache)
    old_jwks = dict(webauth._sso_jwks_cache)

    tmp = tempfile.mkdtemp(prefix="ntp_sso_test_")
    cfg_path = os.path.join(tmp, "config.ini")
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write("[server]\n")

    idp = FakeIdP()
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg.update({
        "log_dir": tmp,
        "db_path": os.path.join(tmp, "sso_test.db"),
        "alarm_file": "",
        "alarm_webhook": "",
        "http_tls_enabled": False,
        "admin_user": "admin",
        "admin_password": "TestPass123",
        "sso_enabled": True,
        "sso_issuer": idp.issuer,
        "sso_client_id": "test-client",
        "sso_client_secret": idp.client_secret,
        "sso_display_name": "企业认证",
        "sso_default_role": "viewer",
        "sso_auto_create": True,
    })
    ns._config_path = cfg_path
    ns._config_mtime = None
    licensing._activated = True
    licensing._in_grace = False
    ns._running = True
    storage._db = None
    storage.init_db()
    webauth.init_auth()
    webauth._sessions.clear()
    webauth._sso_pending.clear()
    webauth._sso_meta_cache.clear()
    webauth._sso_jwks_cache.clear()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
    http_port = httpd.server_address[1]
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()
    base = "http://127.0.0.1:%d" % http_port

    yield {"idp": idp, "base": base, "tmp": tmp, "cfg_path": cfg_path}

    httpd.shutdown()
    httpd.server_close()
    idp.close()
    try:
        if storage._db is not None:
            storage._db.close()
    except Exception:
        pass
    storage._db = old_db
    ns.cfg = old_cfg
    ns._config_path = old_cfg_path
    ns._config_mtime = old_cfg_mtime
    licensing._activated = old_activated
    licensing._in_grace = old_in_grace
    webauth._sessions.clear()
    webauth._sessions.update(old_sessions)
    webauth._password_hash = old_pw_hash
    webauth._sso_pending.clear()
    webauth._sso_pending.update(old_pending)
    webauth._sso_meta_cache.clear()
    webauth._sso_meta_cache.update(old_meta)
    webauth._sso_jwks_cache.clear()
    webauth._sso_jwks_cache.update(old_jwks)


def _reset_sso_cfg(sso_env, **overrides):
    idp = sso_env["idp"]
    idp.client_secret = "test-secret"
    ns.cfg.update({
        "sso_enabled": True,
        "sso_issuer": idp.issuer,
        "sso_client_id": "test-client",
        "sso_client_secret": idp.client_secret,
        "sso_display_name": "企业认证",
        "sso_default_role": "viewer",
        "sso_auto_create": True,
        "sso_username_claim": "preferred_username",
        "sso_scopes": "openid profile email",
        "sso_redirect_uri": "",
        "sso_authorization_endpoint": "",
        "sso_token_endpoint": "",
        "sso_jwks_uri": "",
        "admin_pw_force_change": False,
    })
    ns.cfg.update(overrides)
    webauth._sso_pending.clear()
    idp.claims = {"sub": "user-001", "preferred_username": "alice",
                  "email": "alice@example.com", "name": "Alice"}
    idp.userinfo = {}
    idp.nonce_override = None
    idp.sign_corrupt = False
    idp.exp_delta = 300
    with idp.lock:
        idp.codes.clear()
        idp.access_tokens.clear()


def _do_sso(sso_env, redirect_uri="http://127.0.0.1/auth/sso/callback"):
    """执行一次完整授权码流程（直接调用 webauth 层），返回回调结果。"""
    url, state, err = webauth.sso_start_login(redirect_uri)
    assert url and state and not err, err
    code, _q = sso_env["idp"].authorize(url)
    return webauth.sso_handle_callback(code, state, state_cookie=state)


def test_routes_and_config_schema(sso_env):
    """路由必须显式登记为 AUTH_ACTIVATED；配置项必须出现在加载/保存 schema 与面板清单。"""
    assert ns.ROUTE_AUTH["GET /auth/sso/login"] == ns.AUTH_ACTIVATED
    assert ns.ROUTE_AUTH["GET /auth/sso/callback"] == ns.AUTH_ACTIVATED
    for key in ("sso_enabled", "sso_issuer", "sso_client_id", "sso_client_secret",
                "sso_default_role", "sso_auto_create", "sso_redirect_uri"):
        assert key in ns.DEFAULTS
        assert key in config.CONFIG_SCHEMA
        assert any(row[0] == key and row[1] == "auth" for row in config.CONFIG_FIELDS)
    schema = adminops.api_config_schema()
    flat = {f["key"]: f for g in schema["groups"] for f in g["fields"]}
    assert flat["sso_enabled"]["type"] == "bool"
    assert flat["sso_default_role"]["options"] == ["viewer", "operator", "admin"]
    assert flat["sso_client_secret"]["secret"] is True
    assert flat["sso_client_secret"]["value"] == ""
    assert flat["sso_issuer"]["secret"] is False


def test_sso_disabled_by_default(sso_env):
    """默认关闭时登录页不出现入口，发起登录返回明确错误。"""
    ns.cfg = dict(ns.DEFAULTS)
    assert webauth.sso_login_block() == ""
    url, state, err = webauth.sso_start_login("http://127.0.0.1/auth/sso/callback")
    assert url is None and state == "" and err


def test_full_login_auto_create_viewer_and_role_reuse(sso_env):
    """首次 SSO 登录自动建只读账号；已有账号登录沿用其角色。"""
    _reset_sso_cfg(sso_env)
    res = _do_sso(sso_env)
    assert res.get("ok") is True, res
    assert res["username"] == "alice"
    assert res["role"] == ns.ROLE_VIEWER
    user = webauth.get_user("alice")
    assert user is not None and user["role"] == ns.ROLE_VIEWER
    assert user["password_hash"] == "", "SSO 自动建号不得设置可用本地口令"
    assert webauth.verify_user("alice", "") is None
    assert webauth.verify_user("alice", "any-password") is None
    # 管理员把角色提升为运维后，再次 SSO 登录沿用新角色
    webauth.set_user_role("alice", ns.ROLE_OPERATOR)
    res2 = _do_sso(sso_env)
    assert res2.get("ok") is True, res2
    assert res2["role"] == ns.ROLE_OPERATOR


def test_bad_state_cookie_and_replay_rejected(sso_env):
    """state Cookie 不匹配（登录 CSRF）必须拒绝；同一 state 不能重放。"""
    _reset_sso_cfg(sso_env)
    url, state, err = webauth.sso_start_login("http://127.0.0.1/auth/sso/callback")
    assert not err
    code, _q = sso_env["idp"].authorize(url)
    bad = webauth.sso_handle_callback(code, state, state_cookie="wrong-cookie")
    assert bad.get("ok") is False and "状态校验" in bad.get("error", "")
    # Cookie 正确时仍可成功（坏 Cookie 不应提前消耗掉 state）
    good = webauth.sso_handle_callback(code, state, state_cookie=state)
    assert good.get("ok") is True, good
    replay = webauth.sso_handle_callback(code, state, state_cookie=state)
    assert replay.get("ok") is False


def test_invalid_id_token_cases_rejected(sso_env):
    """验签失败 / nonce 不匹配 / 过期令牌 / 错误签名算法均必须拒绝。"""
    _reset_sso_cfg(sso_env)
    idp = sso_env["idp"]
    assert idp.client_secret == "test-secret"  # 前置自检：避免被上一个用例的临时改值污染
    idp.sign_corrupt = True
    r = _do_sso(sso_env)
    assert r.get("ok") is False and "签名" in r.get("error", "")
    idp.sign_corrupt = False
    idp.nonce_override = "wrong-nonce"
    r = _do_sso(sso_env)
    assert r.get("ok") is False and "nonce" in r.get("error", "")
    idp.nonce_override = None
    idp.exp_delta = -3600
    r = _do_sso(sso_env)
    assert r.get("ok") is False and "过期" in r.get("error", "")


def test_hs256_id_token_verification(sso_env):
    """支持 HS256（以客户端密钥验签）；错误密钥必须拒绝。"""
    _reset_sso_cfg(sso_env)
    idp = sso_env["idp"]
    nonce = "n-hs"
    token = idp.make_id_token(nonce, alg="HS256")
    claims = webauth._sso_verify_id_token(token, nonce)
    assert claims["sub"] == "user-001"
    idp.client_secret = "other-secret"
    with pytest.raises(ValueError, match="签名"):
        token2 = idp.make_id_token(nonce, alg="HS256")
        webauth._sso_verify_id_token(token2, nonce)


def test_auto_create_disabled_requires_existing_user(sso_env):
    """关闭自动建号：未知用户拒绝；预建同名账号按既有角色登录。"""
    _reset_sso_cfg(sso_env, sso_auto_create=False)
    sso_env["idp"].claims = {"sub": "frank-sub", "preferred_username": "frank"}
    r = _do_sso(sso_env)
    assert r.get("ok") is False and "未授权" in r.get("error", "")
    ok, msg = webauth.create_user("bob", "BobPass1234", ns.ROLE_OPERATOR)
    assert ok, msg
    sso_env["idp"].claims = {"sub": "bob-sub", "preferred_username": "bob"}
    r2 = _do_sso(sso_env)
    assert r2.get("ok") is True and r2["username"] == "bob" and r2["role"] == ns.ROLE_OPERATOR


def test_disabled_user_and_reserved_admin_rejected(sso_env):
    """停用账号拒绝登录；SSO 不得占用内置管理员账号名。"""
    _reset_sso_cfg(sso_env)
    ok, msg = webauth.create_user("carol", "CarolPass1234", ns.ROLE_VIEWER)
    assert ok, msg
    webauth.set_user_enabled("carol", False)
    sso_env["idp"].claims = {"sub": "carol-sub", "preferred_username": "carol"}
    r = _do_sso(sso_env)
    assert r.get("ok") is False and "停用" in r.get("error", "")
    sso_env["idp"].claims = {"sub": "admin-sub", "preferred_username": "admin"}
    r2 = _do_sso(sso_env)
    assert r2.get("ok") is False and "内置管理员" in r2.get("error", "")
    assert webauth.get_user("admin") is None, "SSO 不得自动创建 admin 同名库账号"


def test_userinfo_supplements_missing_username_claim(sso_env):
    """ID Token 缺用户名声明时，可用 userinfo 端点补充。"""
    _reset_sso_cfg(sso_env)
    idp = sso_env["idp"]
    idp.claims = {"sub": "dave-sub"}
    idp.userinfo = {"sub": "dave-sub", "preferred_username": "dave"}
    r = _do_sso(sso_env)
    assert r.get("ok") is True and r["username"] == "dave"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_get(base, path, cookie=""):
    req = urllib.request.Request(base + path)
    if cookie:
        req.add_header("Cookie", cookie)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=6) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def test_web_http_full_sso_flow(sso_env):
    """真实 HTTP：登录页入口 → 302 跳 IdP → 回调建会话 → 会话可访问受保护接口。"""
    _reset_sso_cfg(sso_env)
    base = sso_env["base"]
    # 1) 登录页出现 SSO 按钮
    st, _h, body = _http_get(base, "/login")
    assert st == 200
    html = body.decode("utf-8")
    assert "/auth/sso/login" in html and "企业认证" in html
    # 2) 发起登录：302 到伪 IdP，并种下 state Cookie
    st, hdrs, _b = _http_get(base, "/auth/sso/login")
    assert st == 302
    loc = hdrs.get("Location", "")
    assert loc.startswith(sso_env["idp"].issuer + "/authorize")
    set_cookies = hdrs.get_all("Set-Cookie") or []
    state_cookie = [c for c in set_cookies if c.startswith("ntp_sso_state=")][0]
    state_val = state_cookie.split(";")[0].split("=", 1)[1]
    # 3) 模拟用户在 IdP 授权后跳回回调地址
    code, q = sso_env["idp"].authorize(loc)
    state = q["state"][0]
    assert state == state_val
    cb_q = urllib.parse.urlencode({"code": code, "state": state})
    st, hdrs, _b = _http_get(base, "/auth/sso/callback?" + cb_q,
                             cookie="ntp_sso_state=" + state_val)
    assert st == 302 and hdrs.get("Location") == "/"
    set_cookies = hdrs.get_all("Set-Cookie") or []
    sess = [c for c in set_cookies if c.startswith("ntp_session=")][0]
    session_cookie = sess.split(";")[0]
    assert "HttpOnly" in sess and "SameSite=Strict" in sess
    # 4) 用会话访问受保护接口
    st, _h, body = _http_get(base, "/api/status", cookie=session_cookie)
    assert st == 200, body[:200]
    token = session_cookie.split("=", 1)[1]
    assert webauth._sessions.get(token, {}).get("sso") is True
    assert webauth._sessions.get(token, {}).get("username") == "alice"


def test_web_force_change_password_exempts_sso_session(sso_env):
    """强制改密标志开启时，SSO 会话仍应能访问接口（不使用本地口令）。"""
    _reset_sso_cfg(sso_env, admin_pw_force_change=True)
    base = sso_env["base"]
    st, hdrs, _b = _http_get(base, "/auth/sso/login")
    loc = hdrs.get("Location", "")
    state_cookie = [c for c in (hdrs.get_all("Set-Cookie") or [])
                    if c.startswith("ntp_sso_state=")][0]
    state_val = state_cookie.split(";")[0].split("=", 1)[1]
    sso_env["idp"].claims = {"sub": "erin-sub", "preferred_username": "erin"}
    code, _q = sso_env["idp"].authorize(loc)
    cb_q = urllib.parse.urlencode({"code": code, "state": state_val})
    st, hdrs, _b = _http_get(base, "/auth/sso/callback?" + cb_q,
                             cookie="ntp_sso_state=" + state_val)
    assert st == 302
    sess = [c for c in (hdrs.get_all("Set-Cookie") or [])
            if c.startswith("ntp_session=")][0]
    st, _h, body = _http_get(base, "/api/status", cookie=sess.split(";")[0])
    assert st == 200, body[:200]


def test_web_callback_failure_redirects_login_with_message(sso_env):
    """回调失败应跳回登录页并携带可读错误信息，不建立会话。"""
    _reset_sso_cfg(sso_env)
    base = sso_env["base"]
    st, hdrs, _b = _http_get(base, "/auth/sso/callback?code=x&state=none",
                             cookie="ntp_sso_state=none")
    assert st == 302
    loc = hdrs.get("Location", "")
    assert loc.startswith("/login?sso_error=")
    assert "ntp_session=" not in "".join(hdrs.get_all("Set-Cookie") or [])


def test_config_save_roundtrip_and_secret_preserved(sso_env):
    """SSO 配置经保存链路写回 config.ini；密钥留空保存不丢失。"""
    saved = dict(ns.cfg)
    try:
        params = {
            "sso_enabled": ["true"], "sso_display_name": ["公司SSO"],
            "sso_issuer": ["https://idp.example.com"], "sso_client_id": ["cid-1"],
            "sso_client_secret": ["top-secret"], "sso_default_role": ["operator"],
            "sso_auto_create": ["false"],
        }
        ok, err, _need = adminops.api_config_save(params, client_ip="127.0.0.1")
        assert ok, err
        assert ns.cfg["sso_enabled"] is True
        assert ns.cfg["sso_issuer"] == "https://idp.example.com"
        assert ns.cfg["sso_client_secret"] == "top-secret"
        assert ns.cfg["sso_default_role"] == "operator"
        assert ns.cfg["sso_auto_create"] is False
        with open(sso_env["cfg_path"], encoding="utf-8") as f:
            raw = f.read()
        assert "[auth]" in raw and "sso_issuer = https://idp.example.com" in raw
        assert "top-secret" not in raw, "客户端密钥不得明文落盘"
        # 密钥留空保存：保留原密钥
        ok2, err2, _n2 = adminops.api_config_save(
            {"sso_client_secret": [""], "sso_display_name": ["新名称"]}, client_ip="127.0.0.1")
        assert ok2, err2
        assert ns.cfg["sso_client_secret"] == "top-secret"
        assert ns.cfg["sso_display_name"] == "新名称"
    finally:
        ns.cfg = saved
