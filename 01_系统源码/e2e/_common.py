# -*- coding: utf-8 -*-
"""E2E 公共助手（单一数据源）：消除各 e2e 脚本手抄的 HTTP / 登录 / 断言助手。

为什么抽出来：e2e_analytics / e2e_audit_compliance / e2e_alarm_storage 等脚本原本各写
一套 check / jget / jpost / login / wait_for，签名与实现逐渐漂移（例如 do_http 有的返回
2 元组、有的返回 3 元组），改一处逻辑要在多处同步。这里集中实现，各脚本只保留一行 shim
把 BASE 等本地常量填进默认参数，调用点（check/jget(...)）完全不变，避免回归。

本模块只服务于「手动端到端验证」脚本，不在发版门禁内；改动后用 py_compile 校验，
并建议挑一个 e2e 脚本真起实例跑一遍做冒烟。
"""
import json
import time
import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request


def do_http(method, path, opener, base, data=None, ctype=None, timeout=10):
    """发 HTTP 请求，返回 (status, body_bytes, headers)。HTTP 错误码不抛异常。"""
    req = urllib.request.Request(base + path, data=data, method=method)
    if ctype:
        req.add_header("Content-Type", ctype)
    # 会话写接口要求同源（CSRF 防护）：E2E 脚本模拟浏览器自动带上 Origin
    if method != "GET" and base.startswith("http"):
        req.add_header("Origin", base.rstrip("/"))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def jget(opener, path, base, timeout=5):
    """GET 并解析 JSON，返回 (status, dict)；解析失败返回 (status, {})。"""
    st, body, _ = do_http("GET", path, opener, base, timeout=timeout)
    try:
        return st, json.loads(body.decode("utf-8"))
    except Exception:
        return st, {}


def jpost(opener, path, params, base, timeout=10):
    """以 form-urlencoded 提交并解析 JSON，返回 (status, dict)。"""
    body = urllib.parse.urlencode(params).encode()
    st, raw, _ = do_http("POST", path, opener, base, body,
                         "application/x-www-form-urlencoded", timeout)
    try:
        return st, json.loads(raw.decode("utf-8"))
    except Exception:
        return st, {}


def post_json(opener, path, obj, base, timeout=5):
    """发 JSON 请求体（Content-Type: application/json），返回解析后的 dict。"""
    req = urllib.request.Request(base + path, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Origin": base.rstrip("/")})
    return json.loads(opener.open(req, timeout=timeout).read())


def new_opener():
    """返回一个带 Cookie 处理的 opener 与其 CookieJar。"""
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    return op, cj


def login(base, user, pw, timeout=10):
    """用账号密码登录（form-urlencoded），返回 (opener, status, data)。"""
    op, _ = new_opener()
    st, d = jpost(op, "/api/login", {"username": user, "password": pw}, base, timeout)
    return op, st, d


def wait_for(pred, timeout, interval=0.5, desc=""):
    """轮询直到 pred() 为真；返回 (是否成功, 最后一次返回值)。"""
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = pred()
        if last:
            return True, last
        time.sleep(interval)
    return False, last


def check(name, ok, detail="", res=None):
    """统一断言：打印 [OK]/[FAIL] 并记录到 res（(PASS, FAIL) 元组）。

    res 留空时只打印不记录（适合本就不需要汇总的脚本）。
    """
    if res is not None:
        (res[0] if ok else res[1]).append(name)
    tail = ""
    if detail:
        tail = ("  (" + detail + ")") if ok else ("  → " + detail)
    print("  [%s] %s%s" % ("OK" if ok else "FAIL", name, tail))
    return ok
