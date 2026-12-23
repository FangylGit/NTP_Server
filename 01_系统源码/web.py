# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】浏览器打开的那个管理页面靠它撑着
# ======================================================================
# 开机时主程序开一个后台线程跑 http_loop，之后浏览器访问
# http://本机IP:18080 的请求都由这里接。它做两件事：
#   · 把登录页、仪表盘等网页内容发给浏览器；
#   · 接收页面上所有 /api/... 请求（看状态、改设置、导出日志等），
#     转给对应模块处理，再把结果送回去。
# 一次请求的流程：收到地址和参数 → 先判断这个地址要不要登录、要什么
# 权限（_route_level 就是那张"地址 → 权限"对照表）→ 没登录的赶去登录页，
# 权限不够的直接拒绝 → 通过后按地址分派到具体函数 → 返回结果。
# 主要零件：Handler 里的 do_GET / do_POST 分别处理"看"和"改"两类请求；
# http_loop 是常驻的服务器循环；大量 api_ 开头的函数对应面板各个按钮。
# 关键判断：登录、首次改密、激活这几页不需要登录就能访问，否则没激活时
# 连激活页面都打不开。
# ======================================================================
# Web 面板服务器域（P3 拆域，从 ntp_server.py 抽出）。
# 职责：HTTP 请求处理（页面 + 全部 /api 路由）、鉴权级别判定（_route_level）、HTTP 服务器主循环（http_loop）。
# 依赖与约定：
#   1) 本域定义的东西（Handler / http_loop / _route_level）在域内直接用名字；
#   2) 主模块的东西一律按属性写 ns.xxx（cfg、审计、机器码、共享状态、编排函数）；
#   3) 其它域的东西一律按 域名.xxx 访问（见下方 import 段）。
import util_time  # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg），替代散落 strftime
import time
import threading
import sqlite3
import json
import os
import sys
import logging
import hashlib  # 授权码哈希脱敏（避免日志泄露明文）
import subprocess
import getpass
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote, quote
import ntp_server as ns  # 主模块（共享状态/编排函数按属性访问；依赖模块别名守卫）
import adminops
import alarm
import clients
import licensing
import modbus
import ntp_udp
import holdover
import storage
import report
import webauth
import redundancy  # 双机冗余对端互检状态（v1.4.0 新增）
import snmp  # SNMP 状态与 Trap 连通性测试（v1.2.15）
import syslog_fwd  # Syslog 状态与测试消息（v1.2.15）
import refclock  # 参考源状态（v1.2.15）
import ptp  # PTP 状态（v1.2.15）


_MAX_POST_BODY = 64 * 1024 * 1024  # POST 请求体上限（字节），防内存耗尽 DoS；OTA 上传走自身 300MB 上限不受此限制

def _route_level(method: str, path: str) -> int:  # 定义函数 _route_level()
    """返回指定方法与路径的鉴权级别；未登记一律返回最严级别（fail-closed）。"""
    key = method + " " + path  # 精确匹配优先
    if key in ns.ROUTE_AUTH:
        return ns.ROUTE_AUTH[key]
    for m, prefix, lvl in ns.ROUTE_AUTH_PREFIX:  # 前缀兜底
        if m == method and path.startswith(prefix):
            return lvl
    return ns.AUTH_LOGIN  # 未登记：按最严级别处理，确保忘记登记不会导致暴露


def _is_same_origin_request(origin, referer, host, require_origin_for_write=False):
    """同源判定（M1：CSRF 防御）。

    现代浏览器的跨站请求（含 CSRF）必然携带 Origin/Referer，且值与本机（Host）不一致；
    同源页面请求携带一致值，本地脚本/运维工具（urllib、curl）通常不携带这些头。
    因此规则：Origin/Referer 若存在，其 netloc 必须与 Host 同域，否则视为跨站 CSRF 丢弃。
    会话写接口（require_origin_for_write=True）在 Origin/Referer 同时缺失时按跨站拒绝，
    进一步收敛 CSRF 面；Bearer 令牌接口不走此处判定，不受影响。
    """
    if require_origin_for_write and not origin and not referer:
        return False  # 会话写接口缺失 Origin/Referer：按跨站拒绝，防 CSRF 绕过
    for hdr in (origin, referer):
        if not hdr:
            continue
        try:
            netloc = urlparse(hdr).netloc
        except Exception:
            return False
        if host and netloc.lower() != host.lower():
            return False
    return True


def _route_min_role(method: str, path: str) -> str:
    """返回指定方法与路径所需的**最低角色**；未登记一律取最严的 admin（fail-closed）。

    与 _route_level 是正交的两件事：前者管"要不要登录"，本函数管"以什么身份才够"。
    两者都用"未登记取最严"的失败方向 —— 忘记登记只会让接口变得"更难访问"，
    不会让它悄悄对外开放。
    """
    key = method + " " + path  # 精确匹配优先
    if key in ns.ROUTE_MIN_ROLE:
        return ns.ROUTE_MIN_ROLE[key]
    for m, prefix, role in ns.ROUTE_MIN_ROLE_PREFIX:  # 前缀兜底
        if m == method and path.startswith(prefix):
            return role
    return ns.ROLE_ADMIN

def _multipart_parts(raw: bytes, content_type: str) -> dict:
    """极简 multipart/form-data 解析，返回 {字段名: (文件名, 内容 bytes)}。

    为什么不用 cgi.FieldStorage：`cgi` 模块在 Python 3.13 已被移除，用它会让面板在
    新解释器上直接 ImportError（而这类错误只在"有人上传文件"时才暴露，极难提前发现）。
    本函数只做我们需要的极小子集（单层、无嵌套 multipart），用标准库字节操作实现。

    解析不了的输入一律返回空 dict，由调用方给出"未选择文件"的提示，绝不抛异常。
    """
    out = {}
    try:
        marker = "boundary="
        idx = (content_type or "").find(marker)
        if idx < 0:
            return out
        boundary = content_type[idx + len(marker):].split(";")[0].strip().strip('"')
        if not boundary:
            return out
        sep = b"--" + boundary.encode("latin-1")
        for part in raw.split(sep):
            if not part or part in (b"--", b"--\r\n", b"\r\n"):
                continue
            head, _, body = part.partition(b"\r\n\r\n")
            if not _:
                continue
            # 去掉分片末尾的 CRLF
            if body.endswith(b"\r\n"):
                body = body[:-2]
            text = head.decode("utf-8", "replace")
            name = filename = ""
            for line in text.split("\r\n"):
                low = line.lower()
                if low.startswith("content-disposition:"):
                    for token in line.split(";"):
                        token = token.strip()
                        if token.lower().startswith("name="):
                            name = token[5:].strip().strip('"')
                        elif token.lower().startswith("filename="):
                            filename = token[9:].strip().strip('"')
            if name:
                out[name] = (filename, body)
    except Exception:
        return {}
    return out


def _content_disposition(fname: str) -> str:
    """生成 Content-Disposition 响应头值，供文件下载使用。

    纯 ASCII 文件名直接给；含中文等非 ASCII 时按 RFC 5987 追加 filename*=UTF-8''...，
    老浏览器只认 ASCII 的 filename（回退成 download），新浏览器取 filename* 显示原名。
    独立成函数便于单测（不必实例化 Handler）。
    """
    try:
        fname.encode("ascii")
        return 'attachment; filename="%s"' % fname
    except UnicodeEncodeError:
        return 'attachment; filename="download"; filename*=UTF-8\'\'%s' % quote(fname)


class Handler(BaseHTTPRequestHandler):  # 定义类，封装状态与行为
    """HTTP 请求处理器：处理 Web 面板的所有路由（页面 + API）"""

    def handle_one_request(self):
        """顶层兜底（v1.6.2）：任何未捕获异常不再表现为「连接被无响应掐断」。

        历史缺陷（现场实锤）：api_config_save 读 config.ini 抛
        MissingSectionHeaderError（BOM 配置）时，do_POST 无顶层兜底，
        连接被直接关闭 —— 浏览器端只看到 "TypeError: Failed to fetch"，
        真因只有服务端 stderr 日志才有，现场极难定位。
        现改为：尽力回 500 JSON（面板可见「服务端处理异常」）+ ERROR 日志带堆栈。
        客户端中途断开等网络层噪音（OSError 族）照旧静默交回基类，不刷日志。
        """
        try:
            super().handle_one_request()
        except OSError:
            raise  # 客户端断开 / 网络层：ConnectionResetError 等是其子类，属正常噪音
        except Exception as e:  # 兜底：单个请求的未捕获异常不拖垮连接可诊断性
            logging.exception("面板请求处理未捕获异常：%s %s",
                              getattr(self, "command", "?"), getattr(self, "path", "?"))
            try:
                # 异常类型+摘要随 500 回显：现场看面板就知道真因方向，不必先翻服务端日志
                self._send_json(500, {"error": "internal_error",
                                      "message": "服务端处理该请求时发生未捕获异常：%s: %s（详情见服务端日志）"
                                                 % (type(e).__name__, e)})
            except Exception:  # 响应已部分发出 / 客户端已断开：无法补救，交回关闭
                pass

    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8"):
        """发送 HTTP 响应（统一封装 Content-Type / Content-Length / Cache-Control）"""
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")  # 防止浏览器缓存 API 响应
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code, obj):  # 发送 JSON 响应：统一按 UTF-8 序列化，中文不做 ASCII 转义
        """把 obj 序列化为 UTF-8 JSON 并发送，收口各 /api 端点的序列化写法。

        历史写法里每个端点各自 `json.dumps(...).encode()`，既重复又常漏 ensure_ascii=False
        （中文会被转义成不可读的转义序列，可读性差、排查不便）。新增端点请直接调用本方法。
        """
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _send_download(self, fname: str, data: bytes, mime="application/octet-stream",
                       extra_headers=None):
        """发送文件下载响应（attachment，触发浏览器下载而非内联显示）。

        中文文件名按 RFC 5987 编码（见 _content_disposition），避免乱码。
        所有下载端点统一走本方法，禁止各自手抄 send_response + 六连响应头
        （旧端点曾用非 RFC5987 的 `attachment; filename="%s"`，中文文件名会乱码）。
        :param extra_headers: 可选 dict，追加的自定义响应头（如上游包校验头 X-Pkg-*）。
        """
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Disposition", _content_disposition(fname))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")  # 下载文件不缓存（防止下到旧包）
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _get_session(self):
        """从请求 Cookie 中提取会话令牌"""
        return webauth.get_session_from_cookie(self.headers.get("Cookie", ""))

    def _is_authed(self):
        """检查当前请求是否已登录（有效会话 **或** 有效 API 令牌；见 L5）。

        令牌与 Cookie 会话并列生效：持 Bearer 令牌但无 Cookie 的请求不再被登录闸门
        一律拒绝，而是同样走 _role_ok 的角色闸门。
        """
        if webauth.validate_session(self._get_session()):
            return True
        return self._api_token() is not None

    # 令牌解析结果缓存哨兵：() 表示"本次请求尚未解析"，None 表示"没有携带令牌"。
    # BaseHTTPRequestHandler 每个请求新建一个实例，故实例属性天然是请求级的。
    _token_cache = ()

    def _api_token(self):
        """从 Authorization: Bearer <token> 头解析并校验 API 令牌；无则返回 None。

        令牌是"免会话"的机器凭证（供 Zabbix/Ansible/自研平台调用），
        与 Cookie 会话并列生效。解析结果在本次请求内缓存，避免同一请求里
        被 _current_role / _current_user 各查一遍库、并把 last_used 写两次。
        """
        if self._token_cache != ():  # 本次请求已解析过
            return self._token_cache
        info = None
        auth = self.headers.get("Authorization", "") or ""
        if auth.lower().startswith("bearer "):  # 只认 Bearer 形态
            info = webauth.verify_api_token(auth[7:].strip())
            if info:  # 记录最近使用时间/来源 IP（失败不影响本次调用）
                webauth.touch_api_token(info["id"], self.client_address[0])
        self._token_cache = info
        return info

    def _current_role(self):
        """当前请求的有效角色：Bearer 令牌优先，其次 Cookie 会话；都没有返回空串。"""
        tk = self._api_token()
        if tk:
            return tk["role"]
        return webauth.get_session_role(self._get_session())

    def _current_user(self):
        """当前请求的操作用户名（令牌记为 token:<名称>，便于审计区分人与机器）。"""
        tk = self._api_token()
        if tk:
            return "token:" + (tk["name"] or "unnamed")
        return webauth.get_session_username(self._get_session()) or "unknown"

    def _role_ok(self, method: str, path: str) -> bool:
        """角色关卡：不足时回 403 并返回 False，足够时返回 True。"""
        need = _route_min_role(method, path)
        got = self._current_role()
        if ns.role_at_least(got, need):
            return True
        self._send_json(403, {"error": "forbidden", "required_role": need,
                              "message": f"当前账号权限不足（需要 {need} 角色）"})
        logging.warning("角色不足，拒绝 %s %s：need=%s got=%s user=%s ip=%s",
                        method, path, need, got or "(none)", self._current_user(),
                        self.client_address[0])
        return False

    def _csrf_origin_ok(self) -> bool:
        """M1：同源校验。跨站 CSRF 请求必带与 Host 不一致的 Origin/Referer，据此丢弃。
        会话写接口在 Origin/Referer 同时缺失时按跨站拒绝，收敛 CSRF 面。"""
        return _is_same_origin_request(
            self.headers.get("Origin"), self.headers.get("Referer"),
            self.headers.get("Host"), require_origin_for_write=True)

    def _check_trusted_ip(self) -> bool:
        """检查客户端 IP 是否在白名单中；不在则返回 403"""
        client_ip = self.client_address[0]
        if not webauth._is_trusted_ip(client_ip):
            logging.warning("IP %s 不在 trusted_ips 白名单中，拒绝访问 %s", client_ip, self.path)
            self._send_json(403, {"error": "forbidden", "message": "当前 IP 不在白名单中"})
            return False
        return True

    def _redirect(self, location):
        """发送 HTTP 302 重定向"""
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def do_GET(self):
        p = urlparse(self.path)
        # 本路由的鉴权级别。**位置不再决定权限**：下面每个非登录级业务分支都
        # 自带 level 守卫，即便将来有人把分支挪到靠前的位置，也不会因此获得
        # 更宽的访问权限（守卫不成立就继续往下走，最终被登录关卡拦下）。
        level = _route_level("GET", p.path)

        # ---- 关卡 1：IP 白名单（仅 AUTH_PUBLIC 完全豁免）----
        # /api/machine-code 保持公开：授权工具需要从未授权机器上取机器码
        if level > ns.AUTH_PUBLIC:
            if not self._check_trusted_ip():
                return

        # ---- 完全公开路由（AUTH_PUBLIC：不查白名单、不查激活、不查登录）----
        if level == ns.AUTH_PUBLIC and p.path == "/api/machine-code":
            # C1：机器码是唯一可被用于绑定的设备指纹，必须收口到可信管理网段，
            # 避免任意来源拿到机器码后伪造授权请求（fail-closed：非可信即拒绝）。
            if not webauth._is_trusted_ip(self.client_address[0]):
                self._send_json(403, {"error": "machine_code 仅对可信管理网段开放"})
                return
            mc = licensing.get_machine_code()
            self._send_json(200, {
                "machine_code": mc,
                "activated": licensing._activated,
                "in_grace": licensing._in_grace,
                "grace_started": licensing._grace_started,
                "grace_until": licensing._grace_until,
                "grace_remaining": max(0, int(licensing._grace_until - time.time())) if licensing._in_grace else 0,
            })
            return

        # ---- 仅 IP 白名单的公开路由（AUTH_IP_ONLY：未激活时也必须可达）----
        if level == ns.AUTH_IP_ONLY and p.path == "/activate":
            if licensing._activated:
                self._redirect("/login")
            else:
                self._send(200, ns.ACTIVATION_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        # ---- 关卡 2：未激活拦截（AUTH_PUBLIC / AUTH_IP_ONLY 豁免）----
        if level > ns.AUTH_IP_ONLY and not licensing._activated and ns.LICENSE_REQUIRED:
            if p.path.startswith("/api/"):
                self._send_json(403, {"error": "not_activated", "redirect": "/activate"})
            else:
                self._redirect("/activate")
            return

        # ---- 需激活、无需登录的路由（AUTH_ACTIVATED）----
        if level == ns.AUTH_ACTIVATED and p.path == "/login":
            # 默认账号提示：仅密码仍为出厂默认值时显示，改密后自动消失
            # （避免长期把默认口令写在登录页上形成信息泄露）
            if webauth.must_change_password():
                hint = (
                    '<div class="default-hint">检测到当前为首次部署随机初始口令，请尽快在「系统设置」中修改为强口令'
                    "<br>初始口令仅记录在本机部署清单，请勿外泄</div>")
            else:
                hint = ""  # 已改密，不显示提示
            html = (ns.LOGIN_HTML.replace("{{DEFAULT_CRED_HINT}}", hint)  # 替换占位符
                    .replace("{{SSO_LOGIN_BLOCK}}", webauth.sso_login_block()))  # 单点登录入口（未启用时为空）
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return

        # ---- 单点登录（OIDC / OAuth2）：发起跳转与回调换会话 ----
        if level == ns.AUTH_ACTIVATED and p.path == "/auth/sso/login":
            self._sso_login()
            return
        if level == ns.AUTH_ACTIVATED and p.path == "/auth/sso/callback":
            self._sso_callback(p)
            return

        # Prometheus 指标接口：供监控系统采集，不暴露敏感信息，无需登录
        if level == ns.AUTH_ACTIVATED and p.path == "/metrics":
            if not ns.cfg.get("metrics_enabled", True):
                self._send_json(404, {"error": "not found"})  # 未启用时按 404 处理
                return
            self._send(200, report.api_metrics().encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
            return

        # ---- 健康检查端点（供 K8s / Prometheus / 运维脚本探针，无需登录）----
        # /health：存活探针，只要进程在就返回 OK，不检查内部状态（最轻量，每次调用 <1ms）
        if level == ns.AUTH_ACTIVATED and p.path == "/health":
            self._send(200, b'{"status":"ok"}', "application/json; charset=utf-8")
            return
        # /ready：就绪探针，检查核心子系统状态（授权 / DB / NTP socket / Modbus socket）
        # 返回布尔 ready + 每项独立状态，失败时 HTTP 503 供 K8s 自动摘除
        if level == ns.AUTH_ACTIVATED and p.path == "/ready":
            checks = {}
            ok = True
            # 授权（含试用期）
            checks["activated"] = bool(licensing._activated)
            # DB 可达（轻量 SELECT 1）
            try:
                with storage._db_conn() as c:  # 经统一连接出口（退出自动提交+关闭，避免 Windows 文件锁泄漏）
                    c.execute("SELECT 1")
                checks["db"] = True
            except Exception:
                checks["db"] = False
                ok = False
            # NTP UDP socket 是否已初始化并监听
            checks["ntp_socket"] = (ntp_udp._ntp_server_socket is not None)
            # Modbus（默认关闭；启用时才检查 socket）
            if ns.cfg.get("modbus_enabled", False):
                checks["modbus_socket"] = (modbus._modbus_server_socket is not None)
            else:
                checks["modbus_socket"] = True  # 未启用视为就绪（不阻塞 ready）
            # HTTP server 自身（就是我们这个 handler，肯定 OK）
            checks["http"] = True
            for v in checks.values():
                if not v:
                    ok = False
                    break
            body = json.dumps({"ready": ok, "checks": checks}, ensure_ascii=False).encode()
            self._send(200 if ok else 503, body, "application/json; charset=utf-8")
            return

        # ---- 免登录下载（登录页右下角入口；AUTH_ACTIVATED：IP 白名单 + 已激活，无需登录）----
        # 校时脚本 / 说明文档内容在构建期嵌入 _frontend_gen.py，下载时从内存逐字节写出，
        # 运行时零外部文件依赖（与打包成单 exe 的交付形态一致）。客户端包则来自磁盘。
        if level == ns.AUTH_ACTIVATED and p.path == "/api/download/ntp-windows":
            self._send_download("set_ntp_windows.bat",
                                ns.NTP_WINDOWS_SCRIPT.encode("utf-8"),
                                "application/octet-stream")
            return
        if level == ns.AUTH_ACTIVATED and p.path == "/api/download/ntp-linux":
            self._send_download("set_ntp_linux.sh",
                                ns.NTP_LINUX_SCRIPT.encode("utf-8"),
                                "application/octet-stream")
            return
        if level == ns.AUTH_ACTIVATED and p.path == "/api/download/ntp-guide":
            self._send_download("NTP校时设置说明.md",
                                ns.NTP_SETUP_GUIDE.encode("utf-8"),
                                "text/markdown; charset=utf-8")
            return
        if level == ns.AUTH_ACTIVATED and p.path == "/api/download/client":
            pkg = clients._client_pkg_path()  # 定位安装包（兼容源码运行与打包运行两种形态）
            if not pkg:  # 安装包未随本服务一起部署
                self._send_json(404, {
                    "ok": False,
                    "error": "客户端安装包未部署，请将 NTPClient.zip 放入程序目录的「客户端工具」文件夹",
                })
                return
            try:
                # v2.0.0：下载时现场生成"已预置中心参数"的安装包，解压即用，无需再编辑 ini。
                # 地址优先级：配置项 client_center_address > 浏览器访问本面板用的 Host > 本机 IP。
                addr = str(ns.cfg.get("client_center_address", "") or "").strip()
                if not addr:
                    host = (self.headers.get("Host") or "").split(":")[0].strip()
                    if host and host.lower() not in ("127.0.0.1", "localhost", "::1"):
                        addr = host
                if not addr:
                    addr = ns.get_local_ip() or "127.0.0.1"
                port = int(ns.cfg.get("http_port", 18080))
                key = str(ns.cfg.get("client_mgmt_psk", "") or "")
                data = clients.build_configured_client_zip(pkg, addr, port, key)
                fname = os.path.basename(pkg)  # 下载时呈现的文件名
                self._send_download(fname, data, "application/zip")
                logging.info("客户端安装包已下载（已预置中心 %s:%s）: %s (%d bytes, IP=%s)",
                             addr, port, fname, len(data), self.client_address[0])
            except Exception as e:
                self._send_json(500, {"ok": False, "error": "下载失败：%s" % e})
            return

        # ---- 受管客户端专用路由（预共享密钥鉴权，不走面板登录）----
        # 必须放在"未登录拦截"之前：终端无人值守，不可能持有管理员会话，只能用 PSK 独立鉴权。
        # 必须鉴权的原因：本路由能向终端下发可执行文件，匿名可达等于给内网留了任意代码分发后门。
        if level == ns.AUTH_PSK and p.path == "/api/client/pkg":
            if not ns.cfg.get("client_mgmt_enabled", True):
                self._send_json(403, {"error": "client_mgmt_disabled"})
                return
            if not clients._client_psk_ok(self.headers.get("X-Client-Key", "")):
                logging.warning("升级包下载鉴权失败（来源 %s）", self.client_address[0])
                self._send_json(401, {"error": "bad_key"})
                return
            pkg = clients._client_pkg_info()
            if not pkg:
                # 未部署升级包不是错误，而是"还没准备好"，给出可读提示便于现场定位
                self._send_json(404, {"error": "no_pkg",
                                            "detail": "中心未部署升级包，或包内缺少版本信息"})
                return
            try:
                with open(pkg["path"], "rb") as f:
                    blob = f.read()
            except OSError as e:
                self._send_json(500, {"error": "read_failed", "detail": str(e)})
                return
            logging.info("客户端 %s 下载升级包 v%s（%d 字节）",
                         self.client_address[0], pkg["version"], len(blob))
            self._send_download(
                "NTPClient_%s.exe" % pkg["version_full"], blob,
                "application/octet-stream",
                extra_headers={"X-Pkg-Version": pkg["version_full"],  # 版本随包给，客户端无需另查
                               "X-Pkg-Sha256": pkg["sha256"]})        # 客户端据此校验完整性
            return

        # ---- 关卡 3：面板登录（仅 AUTH_LOGIN 级别需要）----
        # 下面所有业务分支都处于本关卡之后，无需各自重复判断登录态；
        # 反过来，任何未登记的路由（level 默认取 AUTH_LOGIN）都会在此被拦下。
        if level >= ns.AUTH_LOGIN and not self._is_authed():
            if p.path.startswith("/api/"):
                self._send_json(401, {"error": "unauthorized", "redirect": "/login"})
            else:
                self._redirect("/login")
            return

        # ---- 关卡 4：角色（RBAC）----
        # ROUTE_AUTH 决定"要不要登录"，ROUTE_MIN_ROLE 决定"以什么身份才够"。
        # 未登记的角色要求取 ROLE_ADMIN（fail-closed），与鉴权级别的默认值同一思路。
        # 只读账号（viewer）因此只能看得到状态/报表/日志，改不了任何东西。
        if level >= ns.AUTH_LOGIN and not self._role_ok("GET", p.path):
            return

        # ---- 首次登录强制改密拦截：密码仍为出厂默认值时，仅放行改密相关路由 ----
        # 例外：超级管理员会话不受强制改密约束；普通会话点了"暂时跳过"后本次会话放行
        _sess = webauth._sessions.get(self._get_session() or "", {})  # 当前会话对象
        _skip_pw_change = (webauth._is_super_admin(_sess.get("username", ""))
                           or _sess.get("skip_pw_change", False)
                           or _sess.get("sso", False))  # 是否豁免强制改密（单点登录会话不使用本地口令）
        if level >= ns.AUTH_LOGIN and webauth.must_change_password() and not _skip_pw_change:
            if p.path == "/change-password":
                # 改密页：默认密码状态下显示"暂时跳过"按钮（服务端占位符替换）
                html = ns.CHANGE_PASSWORD_HTML.replace("{{SKIP_BUTTON}}", ns._SKIP_BUTTON_HTML)
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if p.path.startswith("/api/"):
                # API 请求一律拒绝并提示改密（/api/change-password 在 do_POST 中单独放行）
                self._send_json(403, {
                    "error": "password_change_required",
                    "redirect": "/change-password",
                    "message": "首次登录必须先修改默认密码",
                })
                return
            self._redirect("/change-password")  # 页面请求统一跳转改密页
            return
        # 非强制改密状态（或已豁免）直接访问改密页：不显示跳过按钮
        # ---- 需登录路由：整体下沉到 _get_authed_routes()（已过完登录/角色关卡）----
        if self._get_authed_routes(p):
            return  # 已处理
        self._send_json(404, {"error": "not found"})
        return

    def _get_authed_routes(self, p) -> bool:
        """需登录的 GET 路由分发（由 do_GET 在通过登录/角色关卡后调用）。

        抽出来的原因：这一片是 do_GET 里最大的一块（37 个路由），全部位于
        登录关卡之后、因此都不带 level 守卫；把它整体移出后 do_GET 只剩
        「关卡判定 + 免登录路由」，职责清楚。本次是**纯搬移**，分支逻辑一字未改。

        :return: True = 已处理（不要再往下走）；False = 未匹配（由调用方出 404）
        """
        if p.path == "/change-password":
            html = ns.CHANGE_PASSWORD_HTML.replace("{{SKIP_BUTTON}}", "")
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
            return True

        # ---- 以下为需登录才能访问的路由 ----
        if p.path == "/" or p.path == "/index.html":
            self._send(200, ns.DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return True
        if p.path == "/api/status":
            self._send_json(200, report.api_status())
            return True
        if p.path == "/api/stats":
            self._send_json(200, report.api_stats())
            return True
        if p.path == "/api/clients":
            self._send_json(200, report.api_clients())
            return True
        # 受管客户端列表（装了 NTPClient 的授时终端）。
        # 注意与上面的 /api/clients 区分：那是"来过 NTP 请求的 IP"（网络拓扑用），
        # 本接口是"注册了我们客户端的机器"（以机器码为主键），两者不是一回事。
        if p.path == "/api/managed-clients":
            pkg = clients._client_pkg_info()
            policy, policy_rev = clients._client_policy_get()
            _devices = clients._pure_devices()  # 纯授时设备台账（无客户端，只取时间的那类）
            self._send_json(200, {
                "enabled": bool(ns.cfg.get("client_mgmt_enabled", True)),
                "psk_set": bool(str(ns.cfg.get("client_mgmt_psk", "") or "")),  # 只回布尔的"是否已设"，不回密钥本身
                "offline_seconds": int(ns.cfg.get("client_offline_seconds", 180)),
                "policy": policy,
                "policy_rev": policy_rev,
                "pkg": ({"version": pkg["version"], "version_full": pkg["version_full"],
                         "size": pkg["size"], "sha256": pkg["sha256"]} if pkg else None),
                "pkg_dir": ns.cfg.get("client_upgrade_dir", "升级包"),
                "server_version": ns.VERSION,
                "stats": clients._client_stats(),
                "clients": clients._clients_snapshot(),
                # ---- 纯授时设备（v1.2.12）----
                "acl_mode": ntp_udp._ntp_acl_mode(),          # off / deny / allow
                "device_timeout": int(ns.cfg.get("client_timeout", 900)),  # 在线判定阈值，供前端显示口径（须与 DEFAULTS 一致）
                "devices": _devices,
                "device_stats": clients._pure_device_stats(_devices),
            })
            return True
        if p.path == "/api/topology":  # 条件判断：条件成立时执行（网络结构三层拓扑）
            self._send_json(200, report.api_topology())
            return True
        if p.path == "/api/modbus-clients":
            self._send_json(200, report.api_modbus_clients())
            return True
        if p.path == "/api/log":
            qs = parse_qs(p.query)
            lim = qs.get("limit", ["100"])[0]
            ip = qs.get("ip", [None])[0]
            self._send_json(200, adminops.api_log(lim, ip))
            return True
        if p.path == "/api/app-logs":
            qs = parse_qs(p.query)
            lim = qs.get("limit", ["200"])[0]
            lev = qs.get("level", ["ALL"])[0]
            self._send_json(200, adminops.api_app_log(lim, lev))
            return True
        if p.path == "/api/modbus-logs":
            qs = parse_qs(p.query)
            lim = qs.get("limit", ["100"])[0]
            ip = qs.get("ip", [None])[0]
            self._send_json(200, adminops.api_modbus_log(lim, ip))
            return True
        # 告警聚合统计 + 静默状态查询（GET，无需参数）
        if p.path == "/api/alarm-stats":
            self._send_json(200, alarm.api_alarm_stats())
            return True
        # 告警中心（v1.5.0）：告警事件历史查询（分页/筛选）与 CSV 导出。
        # 与 /api/alarm-stats 的分工要讲清楚，否则前端容易两处都拉、显示还打架：
        #   /api/alarm-stats  —— 内存态，只覆盖本进程 24h 的聚合计数与"进行中"
        #   /api/alarms       —— 落库的历史事件流，可跨重启、可按任意时间段回溯
        if p.path == "/api/alarms":
            qs = parse_qs(p.query)
            self._send_json(200, storage.api_alarm_query(
                level=qs.get("level", [None])[0],
                kind=qs.get("kind", [None])[0],
                state=qs.get("state", [None])[0],
                keyword=qs.get("q", [None])[0],
                start=qs.get("start", [None])[0],
                end=qs.get("end", [None])[0],
                limit=qs.get("limit", ["200"])[0],
                offset=qs.get("offset", ["0"])[0],
            ))
            return True
        if p.path == "/api/alarms/export":
            qs = parse_qs(p.query)
            data = adminops.api_alarm_export_csv(
                level=qs.get("level", [None])[0],
                kind=qs.get("kind", [None])[0],
                state=qs.get("state", [None])[0],
                keyword=qs.get("q", [None])[0],
                start=qs.get("start", [None])[0],
                end=qs.get("end", [None])[0])
            fname = "alarms_%s.csv" % util_time.fmt_stamp()
            self._send_download(fname, data, "text/csv; charset=utf-8")
            ns.audit_log("告警事件导出", "导出 %d 字节" % len(data), self.client_address[0])
            return True
        # 漂移率监控（供 Dashboard 小卡片 + 诊断页查看当前本地晶振漂移状况）
        if p.path == "/api/drift":
            self._send_json(200, holdover.api_drift())
            return True
        if p.path == "/api/license-status":
            info = dict(licensing._activation_info)
            info["activated"] = licensing._activated
            info["in_grace"] = licensing._in_grace
            info["grace_started"] = licensing._grace_started
            info["grace_until"] = licensing._grace_until
            info["grace_remaining"] = max(0, int(licensing._grace_until - time.time())) if licensing._in_grace else 0
            info["days_left"] = licensing.license_days_left()  # 授权剩余天数（-1=永久，None=未知）
            info["machine_code"] = licensing.get_machine_code()
            # 授权编号/客户名称：来自 .lic 文件。旧的 activation.dat 与试用期没有这两个键，
            # 这里补空串，前端渲染无需再判 undefined。
            info.setdefault("license_id", "")
            info.setdefault("customer", "")
            self._send_json(200, info)
            return True

        # ---- v1.2.15 新增：数据库运维 / 审计查询 / OTA / 集成通道状态 ----
        if p.path == "/api/db/info":
            self._send_json(200, adminops.api_db_info())
            return True
        if p.path == "/api/db/backups":
            self._send_json(200, {"backups": adminops.api_db_backups()})
            return True
        if p.path == "/api/audit":
            qs = parse_qs(p.query)
            self._send_json(200, adminops.api_audit_query(
                limit=qs.get("limit", ["200"])[0],
                offset=qs.get("offset", ["0"])[0],
                actor=qs.get("actor", [None])[0],
                action=qs.get("action", [None])[0],
                start=qs.get("start", [None])[0],
                end=qs.get("end", [None])[0],
                keyword=qs.get("q", [None])[0]))
            return True
        if p.path == "/api/audit/actions":
            self._send_json(200, {"actions": adminops.api_audit_actions()})
            return True
        if p.path == "/api/audit/verify":
            self._send_json(200, adminops.api_audit_verify())
            return True
        if p.path == "/api/audit/export":
            qs = parse_qs(p.query)
            data = adminops.api_audit_export_csv(
                actor=qs.get("actor", [None])[0], action=qs.get("action", [None])[0],
                start=qs.get("start", [None])[0], end=qs.get("end", [None])[0],
                keyword=qs.get("q", [None])[0])
            fname = "audit_%s.csv" % util_time.fmt_stamp()
            self._send_download(fname, data, "text/csv; charset=utf-8")
            ns.audit_log("审计日志导出", "导出 %d 字节" % len(data), self.client_address[0])
            return True
        if p.path == "/api/ota/status":
            self._send_json(200, adminops.ota_status())
            return True
        # ---- 集成通道运行状态（SNMP / Syslog / 参考源 / PTP）----
        if p.path == "/api/snmp":
            self._send_json(200, snmp.snmp_status())
            return True
        if p.path == "/api/syslog":
            self._send_json(200, syslog_fwd.syslog_status())
            return True
        if p.path == "/api/refclock":
            self._send_json(200, refclock.refclock_status())
            return True
        if p.path == "/api/ptp":
            self._send_json(200, ptp.ptp_status())
            return True
        # ---- 双因素认证状态（自服务：只看自己的）----
        if p.path == "/api/totp":
            self._send_json(200, webauth.totp_status(self._current_user()))
            return True
        # ---- HTTPS 证书概况 ----
        if p.path == "/api/cert/info":
            self._send_json(200, webauth.cert_info())
            return True
        # ---- 客户端升级包清单（当前包 + 历史归档）----
        if p.path == "/api/upgrade/packages":
            self._send_json(200, clients.list_upgrade_packages())
            return True
        # ---- 运行报表定时推送状态 ----
        if p.path == "/api/report/push":
            self._send_json(200, report.report_push_status())
            return True
        # ---- 双机冗余对端互检状态 ----
        if p.path == "/api/redundancy":
            self._send_json(200, redundancy.redundancy_status())
            return True
        # ---- 验收结论（RTO / 可用性 / 仲裁）与跨机同步导出 ----
        if p.path == "/api/acceptance":
            self._send_json(200, {"rto": redundancy.acceptance_report(),
                                  "availability": redundancy.availability_report(),
                                  "quorum": redundancy.quorum_vote()})
            return True
        if p.path == "/api/replica/export":
            self._send_json(200, redundancy.export_replica())
            return True
        # ---- 扩展配置的动态渲染清单（面板"扩展配置"页用；含当前值与类型）----
        if p.path == "/api/config/schema":
            self._send_json(200, adminops.api_config_schema())
            return True

        # 注：/api/upstream/request 与 /api/clients/<ip>/note 为 POST 路由，
        # 已从 do_GET 迁移至 do_POST（见 do_POST 内对应分支）。

        # 用户管理（多用户 + RBAC）：角色要求 admin，已在关卡 4 统一拦截
        if p.path == "/api/users":
            self._send_json(200, webauth.api_users_get())
            return True
        # 访问令牌列表
        if p.path == "/api/tokens":
            self._send_json(200, webauth.api_tokens_get())
            return True
        if p.path == "/api/config":
            self._send_json(200, adminops.api_config_get())
            return True
        # 配置导出：管理员主动导出完整配置包（zip 下载）
        if p.path == "/api/config/export":
            try:
                zip_bytes, fname = adminops.build_config_export_zip()
                # 配置导出把 config.ini/activation.dat 一起打包外带，属敏感数据外流，
                # 审计必须带来源 IP —— 否则事后只知道"有人导过"，不知道"从哪导的"。
                ns.audit_log("配置导出", "导出配置包 %d bytes" % len(zip_bytes),
                             self.client_address[0])
                self._send_download(fname, zip_bytes, "application/zip; charset=utf-8")
            except Exception as e:
                self._send_json(500, {"ok": False, "error": "导出失败：%s" % e})
            return True
        # 配置导入：multipart/form-data 上传 zip，由 do_POST 处理。
        # GET 命中此路由只提示改用 POST —— 上传动作必须是 POST，不能是 GET。
        # 原实现里还有一个 `and self.command == "POST"` 的分支，但 do_GET 中
        # self.command 恒为 "GET"，该分支永远不成立，属死代码，已一并删除。
        if p.path == "/api/config/import":
            self._send(200, b'{"ok":false,"error":"use POST to upload"}')
            return True
        if p.path == "/api/offset-history":
            qs = parse_qs(p.query)
            rng = qs.get("range", ["24h"])[0]  # 支持 1h/24h/7d，默认 24h
            self._send_json(200, storage.api_offset_history(rng))
            return True
        if p.path == "/api/sync-audit":
            qs = parse_qs(p.query)
            lim = qs.get("limit", ["200"])[0]
            ip = qs.get("ip", [None])[0]
            self._send_json(200, storage.api_sync_audit(lim, ip))
            return True
        if p.path == "/api/report":
            # 运行报表（日报/周报/月报）：自包含 HTML，浏览器直接查看/打印/另存
            qs = parse_qs(p.query)
            period = report.normalize_report_period(qs.get("period", ["daily"])[0])
            html = report.build_run_report(period).encode("utf-8")  # 生成报告 HTML
            self._send(200, html, "text/html; charset=utf-8")  # 内联查看（非下载），统一走 _send
            logging.info("运行报表已生成: period=%s (IP=%s)", period, self.client_address[0])
            return True
        if p.path == "/api/report/export":
            # 报表结构化导出（CSV / JSON）：HTML 没法二次处理，甲方 IT 汇总进自己的报表体系要用
            qs = parse_qs(p.query)
            period = report.normalize_report_period(qs.get("period", ["daily"])[0])
            fmt = qs.get("format", ["csv"])[0]
            data, fname = report.report_export(period, fmt)
            ctype = ("application/json; charset=utf-8" if fname.endswith(".json")
                     else "text/csv; charset=utf-8")
            self._send_download(fname, data, ctype)
            ns.audit_log("报表导出", "%s（%s，%d 字节）" % (period, fname, len(data)),
                         self.client_address[0])
            return True
        if p.path == "/api/diagnose":
            # 一键诊断包导出（仅登录用户）：打包日志+脱敏配置+数据库+告警
            try:
                data, fname = report.build_diagnose_zip()
                self._send_download(fname, data, "application/zip")
                logging.info("诊断包已导出: %s (IP=%s)", fname, self.client_address[0])
            except Exception as e:
                self._send_json(500, {"error": str(e)})
                logging.warning("诊断包导出失败: %s", e)
            return True
        return False  # 未匹配任何路由，交给调用方统一出 404

    def do_POST(self):
        p = urlparse(self.path)
        # 关卡 0：POST 请求体上限（防内存耗尽 DoS）。OTA 上传有自身 300MB 上限，单独放行。
        _cl = int(self.headers.get("Content-Length", 0) or 0)
        if _cl > 0 and p.path != "/api/ota/upload" and _cl > _MAX_POST_BODY:
            self._send_json(413, {"error": "payload_too_large",
                                  "message": "请求体超过上限 %d 字节" % _MAX_POST_BODY})
            return
        # 与 do_GET 同理：鉴权级别由 ROUTE_AUTH 显式声明，代码位置不影响权限
        level = _route_level("POST", p.path)

        # ---- 关卡 1：IP 白名单（仅 AUTH_PUBLIC 完全豁免）----
        if level > ns.AUTH_PUBLIC:
            if not self._check_trusted_ip():
                return

        # ---- 关卡 1.5：CSRF / 同源防御（M1）----
        # 仅对"基于 Cookie 会话"的写接口生效；携带 Authorization(Bearer) 令牌的请求已在鉴权
        # 关卡单独校验，此处跳过同源判定（避免误伤 server-to-server 自动化 API，修复 Fix5 回归）。
        # 客户端心跳走 PSK 预共享密钥，不存在会话级 CSRF，跳过。
        # 跨站请求（含 CSRF）必然携带与 Host 不一致的 Origin/Referer，据此丢弃；
        # 同源页面携带一致值，本地脚本/运维工具无这些头则放行（不误伤合法运维）。
        if (p.path != "/api/client/heartbeat"
                and not self.headers.get("Authorization")
                and not self._csrf_origin_ok()):
            logging.warning("CSRF 防御：丢弃来自异源的写请求 %s（Origin/Referer 与 Host 不一致）", p.path)
            self._send_json(403, {"error": "csrf_origin_mismatch", "message": "非同源请求已被拒绝"})
            return

        # ---- 完全公开路由（AUTH_PUBLIC：未激活的机器也必须能提交授权码）----
        if level == ns.AUTH_PUBLIC and p.path == "/api/activate":
            self._post_activate(p)
            return
        # ---- 关卡 2：未激活拦截（AUTH_PUBLIC / AUTH_IP_ONLY 豁免）----
        if level > ns.AUTH_IP_ONLY and not licensing._activated and ns.LICENSE_REQUIRED:
            self._send_json(403, {"error": "not_activated", "redirect": "/activate"})
            return

        if level == ns.AUTH_ACTIVATED and p.path == "/api/login":
            self._post_login(p)
            return
        # ---- 客户端心跳（预共享密钥鉴权，不走面板登录）----
        # 与 /api/client/pkg 同理，必须放在登录拦截之前：终端没有、也不该有管理员会话。
        # 心跳承担三件事：注册身份（首次）、回传运行指标、领取待执行指令（配置/升级）。
        if level == ns.AUTH_PSK and p.path == "/api/client/heartbeat":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(content_length) if content_length else b"{}"
                hb = json.loads(raw.decode("utf-8"))
                if not isinstance(hb, dict):
                    raise ValueError("payload 不是 JSON 对象")
            except (ValueError, UnicodeDecodeError) as e:
                self._send_json(400, {"error": "bad_payload", "detail": str(e)})
                return
            code, resp = clients._client_heartbeat(hb, self.client_address[0])
            if code != 200:
                logging.warning("客户端心跳被拒（来源 %s）：%s", self.client_address[0], resp.get("error"))
            self._send(code, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
            return

        # ---- 关卡 3：面板登录（仅 AUTH_LOGIN 级别需要）----
        # 历史缺陷：原逻辑对 /api/config、/api/restart 等敏感写接口缺少会话校验，
        # 局域网内任意主机可直接改配置/重启服务。现统一由本关卡兜底 ——
        # 且未登记的路由默认取 AUTH_LOGIN，新增写接口不会再出现同类遗漏。
        if level >= ns.AUTH_LOGIN and not self._is_authed():
            self._send_json(401, {"error": "unauthorized", "redirect": "/login"})
            return

        # ---- 关卡 4：角色（RBAC）—— 与 do_GET 同理，写接口的角色要求更高 ----
        if level >= ns.AUTH_LOGIN and not self._role_ok("POST", p.path):
            return

        # ---- 受管客户端管理（面板侧操作，需登录；全部写审计日志）----
        # 统一前缀 /api/managed-clients/<动作>，动作取路径最后一段，避免为每个动作写一长串 if。
        if p.path.startswith("/api/managed-clients/"):
            self._post_managed_clients(p)
            return
        if self._post_password_change_routes(p):
            return  # 已处理
        # ---- 首次登录强制改密拦截：默认密码状态下除改密/跳过/注销外的写操作一律拒绝 ----
        # 例外：超级管理员会话、已点"暂时跳过"的会话（与 do_GET 的 _skip_pw_change 同型）。
        # 【1.6.2 现场事故】路由分层重构时这两行曾被误留在 _post_password_change_routes
        # 尾部（死代码），本行引用 `_skip_pw` 直接 NameError —— 且仅在 must_change_password()
        # 为 True（面板密码仍是出厂默认值）时触发：超管会话豁免了 GET 拦截、页面一切正常，
        # 但所有需登录 POST（保存配置/重载配置…）全部 500。静态"模块级未定义名"门禁查不出
        # 这种"名字定义在兄弟函数里"的作用域错误，已由 tools/check_undefined.py 的
        # 函数级隐式全局检查 + tests/test_no_undefined.py 看守。
        _sess = webauth._sessions.get(self._get_session() or "", {})  # 当前会话对象
        _skip_pw = (webauth._is_super_admin(_sess.get("username", ""))
                    or _sess.get("skip_pw_change", False)
                    or _sess.get("sso", False))  # 是否豁免
        if level >= ns.AUTH_LOGIN and webauth.must_change_password() and not _skip_pw:
            self._send_json(403, {
                "error": "password_change_required",
                "redirect": "/change-password",
                "message": "首次登录必须先修改默认密码",
            })
            return

        # ---- 需登录写操作路由：整体下沉到 _post_authed_routes() ----
        if self._post_authed_routes(p):
            return  # 已处理
        self._send_json(404, {"error": "not found"})
        return

    def _post_authed_routes(self, p) -> bool:
        """需登录的 POST 路由分发（由 do_POST 在通过登录/角色关卡后调用）。

        抽出来的原因：这是 do_POST 里最大的一块（26 个写操作路由，458 行），
        全部位于登录关卡之后。移出后 do_POST 只剩「关卡判定 + 免登录路由」。
        本次是**纯搬移**，分支逻辑一字未改。

        :return: True = 已处理；False = 未匹配（由调用方统一出 404）
        """
        if p.path == "/api/reload":
            ok, changed, need_restart, err = adminops.reload_config_file()
            self._send_json(200, {
                "ok": ok,
                "changed": changed,
                "need_restart": need_restart,
                "error": err,
            })
            return True

        # 用户管理写操作（action: create/set_role/set_password/set_enabled/delete）
        if p.path == "/api/users":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            params = parse_qs(body)
            code, payload = webauth.api_users_post(params, operator=self._current_user())
            self._send_json(code, payload)
            return True
        # 访问令牌签发 / 吊销
        if p.path == "/api/tokens":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            params = parse_qs(body)
            code, payload = webauth.api_tokens_post(params, operator=self._current_user())
            self._send_json(code, payload)
            return True
        if p.path == "/api/config":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            params = parse_qs(body)
            ok, err, need_restart = adminops.api_config_save(params, client_ip=self.client_address[0])
            self._send_json(200, {
                "ok": ok, "error": err, "need_restart": need_restart,
            })
            return True

        # ---- v1.2.15 新增：数据库运维 ----
        if p.path == "/api/db/backup":
            self._send_json(200, adminops.api_db_backup())
            return True
        if p.path == "/api/db/vacuum":
            self._send_json(200, adminops.api_db_vacuum())
            return True
        if p.path == "/api/db/restore":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                params = parse_qs(body)
                path = (params.get("path", [""])[0] or "").strip()
                if not path:
                    self._send_json(400, {"ok": False, "message": "缺少 path 参数"})
                    return True
                self._send_json(200, adminops.api_db_restore(path, self.client_address[0]))
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "参数错误：%s" % e})
            return True

        # ---- 服务端自身 OTA：上传 / 确认应用 / 放弃 / 回滚 ----
        if p.path == "/api/ota/upload":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(content_length) if content_length else b""
                ctype = self.headers.get("Content-Type", "")
                fname, version = "", ""
                if ctype.startswith("multipart/form-data"):
                    parts = _multipart_parts(raw_body, ctype)
                    if "file" not in parts:
                        self._send_json(200, {"ok": False, "message": "未找到 file 字段"})
                        return True
                    fname, raw_body = parts["file"]
                    if "version" in parts:
                        version = parts["version"][1].decode("utf-8", "replace").strip()
                else:
                    fname = self.headers.get("X-Filename", "ntp_server_ota.exe")
                    version = self.headers.get("X-Version", "")
                self._send_json(200, adminops.api_ota_upload(
                    raw_body, filename=fname, version=version,
                    client_ip=self.client_address[0]))
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "上传失败：%s" % e})
            return True
        if p.path == "/api/ota/apply":
            self._send_json(200, adminops.api_ota_apply(self.client_address[0]))
            return True
        if p.path == "/api/ota/rollback":
            self._send_json(200, adminops.api_ota_rollback(self.client_address[0]))
            return True

        # ---- 双因素认证（TOTP）管理：begin / confirm / disable ----
        if p.path == "/api/totp":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                params = parse_qs(body)
                action = (params.get("action", [""])[0] or "status").strip().lower()
                # 跨用户操作（管理员给他人重置/关闭）在业务分支里另查角色，
                # 与 /api/change-password 同款做法；默认只允许操作自己。
                target = (params.get("username", [""])[0] or "").strip() or self._current_user()
                me = self._current_user()
                if target != me and not ns.role_at_least(self._current_role(), ns.ROLE_ADMIN):
                    self._send_json(403, {"ok": False, "error": "只能管理自己的双因素认证"})
                    return True
                if action == "status":
                    self._send_json(200, webauth.totp_status(target))
                elif action == "begin":
                    res = webauth.totp_begin_setup(target)
                    ns.audit_log("TOTP 开始绑定", "账号 %s" % target, self.client_address[0])
                    self._send_json(200, res)
                elif action == "confirm":
                    res = webauth.totp_confirm(target, params.get("code", [""])[0])
                    if res.get("ok"):
                        ns.audit_log("TOTP 启用", "账号 %s" % target, self.client_address[0])
                    self._send_json(200, res)
                elif action == "disable":
                    res = webauth.totp_disable(target)
                    if res.get("ok"):
                        ns.audit_log("TOTP 关闭", "账号 %s" % target, self.client_address[0])
                    self._send_json(200, res)
                else:
                    self._send_json(400, {"ok": False, "message": "未知操作：%s" % action})
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "参数错误：%s" % e})
            return True

        # ---- HTTPS 证书：上传 / 生成自签 ----
        if p.path == "/api/cert/upload":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(content_length) if content_length else b""
                ctype = self.headers.get("Content-Type", "")
                cert_pem = key_pem = b""
                if ctype.startswith("multipart/form-data"):
                    parts = _multipart_parts(raw_body, ctype)
                    if "cert" not in parts or "key" not in parts:
                        self._send_json(200, {"ok": False,
                                              "message": "需要同时选择证书文件（字段 cert）与私钥文件（字段 key）"})
                        return True
                    cert_pem = parts["cert"][1]
                    key_pem = parts["key"][1]
                else:
                    # 兼容 JSON：{"cert": "-----BEGIN...", "key": "-----BEGIN..."}
                    obj = json.loads(raw_body.decode("utf-8"))
                    cert_pem = (obj.get("cert") or "").encode("utf-8")
                    key_pem = (obj.get("key") or "").encode("utf-8")
                self._send_json(200, webauth.api_cert_upload(cert_pem, key_pem,
                                                            self.client_address[0]))
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "上传失败：%s" % e})
            return True
        if p.path == "/api/cert/generate":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                params = parse_qs(body)
                cn = (params.get("cn", [""])[0] or "").strip()
                try:
                    days = int(params.get("days", ["825"])[0] or 825)
                except ValueError:
                    days = 825
                self._send_json(200, webauth.api_cert_generate(cn, days, self.client_address[0]))
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "生成失败：%s" % e})
            return True

        # ---- 告警通道 / 日志通道连通性测试 ----
        if p.path == "/api/snmp/test":
            ok = snmp.send_trap("INFO", "SNMP Trap 连通性测试",
                                "来自面板的手动测试，收到即说明 Trap 通道可用")
            self._send_json(200, {"ok": bool(ok),
                                  "message": "已发送测试 Trap" if ok else
                                             "未发送（请先在配置中启用 Trap 并填写接收地址）"})
            return True
        if p.path == "/api/syslog/test":
            ok = syslog_fwd.send_test_message()
            self._send_json(200, {"ok": bool(ok),
                                  "message": "测试日志已入队" if ok else
                                             "未发送（请先在配置中启用 Syslog 并填写服务器地址）"})
            return True

        # ---- 客户端升级包上传（覆盖 NTPClient.exe，旧包自动归档）----
        if p.path == "/api/upgrade/packages":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw_body = self.rfile.read(content_length) if content_length else b""
                ctype = self.headers.get("Content-Type", "")
                fname = "NTPClient.exe"
                if ctype.startswith("multipart/form-data"):
                    parts = _multipart_parts(raw_body, ctype)
                    key = "file" if "file" in parts else (next(iter(parts)) if parts else "")
                    if not key:
                        self._send_json(200, {"ok": False, "message": "未找到 file 字段"})
                        return True
                    fname, raw_body = parts[key]
                res = clients.install_upgrade_package(raw_body, filename=fname)
                if res.get("ok"):
                    info = res.get("info") or {}
                    extra = ""
                    if res.get("same_version"):
                        extra = "（与上一版版本号相同）"
                    elif res.get("downgrade"):
                        extra = "（注意：版本号低于上一版 %s）" % res.get("previous_version")
                    ns.audit_log("上传客户端升级包",
                                 "版本 %s，%d 字节，原包已归档为 %s%s"
                                 % (info.get("version"), info.get("size") or 0,
                                    res.get("archived") or "无", extra),
                                 self.client_address[0])
                    logging.warning("面板上传客户端升级包：v%s（%.1f MB）",
                                    info.get("version"), (info.get("size") or 0) / 1048576.0)
                self._send_json(200, res)
            except Exception as e:
                self._send_json(400, {"ok": False, "message": "上传失败：%s" % e})
            return True

        # ---- 客户端升级灰度下发（按 IP 名单 / 百分比）----
        if p.path == "/api/upgrade/packages/rollout":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(content_length) if content_length else b"{}"
                req = json.loads(raw.decode("utf-8"))
                if not isinstance(req, dict):
                    raise ValueError("payload 不是 JSON 对象")
            except (ValueError, UnicodeDecodeError) as e:
                self._send_json(400, {"ok": False, "error": "bad_payload", "detail": str(e)})
                return True
            ips = req.get("ips") or []
            if not isinstance(ips, list):
                ips = [ips]
            res = clients.rollout_upgrade(
                str(req.get("version") or ""), ips=ips,
                percent=req.get("percent"), include_uptodate=bool(req.get("include_uptodate")))
            if res.get("ok"):
                ns.audit_log("灰度下发客户端升级",
                             "版本 %s，命中 %d 台（IP 名单 %d 个，比例 %s%%）"
                             % (res.get("version"), res.get("count"),
                                len([x for x in ips if str(x).strip()]),
                                res.get("percent")),
                             self.client_address[0])
                logging.warning("面板灰度下发客户端升级：v%s → %d 台",
                                res.get("version"), res.get("count"))
            self._send_json(200 if res.get("ok") else 400, res)
            return True

        # ---- 运行报表立即推送 / 通道连通性测试 ----
        if p.path == "/api/report/push/test":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                req = json.loads(raw) if raw.strip().startswith("{") else {}
            except (ValueError, UnicodeDecodeError):
                req = {}
            res = report.test_report_channel(str(req.get("channel") or ""))
            ns.audit_log("报表通道测试", "%s：%s" % (res.get("channel"), res.get("detail")),
                         self.client_address[0])
            self._send_json(200 if res.get("ok") else 400, res)
            return True
        if p.path == "/api/report/push":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                req = json.loads(raw) if raw.strip().startswith("{") else {}
            except (ValueError, UnicodeDecodeError):
                req = {}
            res = report.send_report_now(period=str(req.get("period") or ""),
                                         channel=str(req.get("channel") or ""),
                                         trigger="manual")
            ns.audit_log("手动推送运行报表",
                         "%s，通道 %s：%s" % (res.get("period"), res.get("channel"),
                                            res.get("detail")),
                         self.client_address[0])
            self._send_json(200 if res.get("ok") else 400, res)
            return True

        if p.path == "/api/restart":
            # 面板触发重启：返回响应后由独立 PowerShell helper 脚本等待当前进程退出，再按运行模式拉起新实例。
            # 三种模式：SCM 服务（Stop/Start-Service）/ SYSTEM+计划任务（schtasks /run）/ 独立运行（Start-Process）。
            def _delayed_restart():
                try:
                    time.sleep(1.5)  # 让 HTTP 响应完整返回给浏览器
                    if sys.platform != "win32":
                        # Linux：走优雅停机（落盘/关端口/停止 slew），由 systemd Restart=always 拉起新实例
                        logging.info("面板触发服务重启（Linux）：请求优雅停机，由外部监管器拉起")
                        if os.environ.get("NTP_LINUX_SUPERVISED") != "1" and not os.environ.get("INVOCATION_ID"):
                            logging.warning("当前非 systemd 托管（无 NTP_LINUX_SUPERVISED/INVOCATION_ID），"
                                            "进程退出后不会自动拉起，请手动执行 start.sh 或 systemctl start win-ntp-server")
                        ns.request_shutdown()
                        return
                    # PyInstaller onefile 下必须解析出用户看到的原始 exe 路径才能正确重启
                    exe = adminops.resolve_self_exe()  # 解析真实可执行文件路径
                    args = list(sys.argv[1:])  # 原样透传启动参数
                    pid = os.getpid()
                    work_dir = os.path.dirname(exe) if exe else ns.BASE_DIR  # 新实例工作目录=exe 所在目录
                    service_mode = os.environ.get("NTP_SERVICE_MODE") == "1"  # ntp_service.exe 注入的服务模式标记
                    # SYSTEM 账户运行通常意味着由计划任务拉起（schtasks 任务以 SYSTEM 运行）
                    task_mode = (not service_mode) and getpass.getuser().upper() == "SYSTEM"
                    restart_ps = os.path.join(tempfile.gettempdir(), f"ntp_restart_{pid}.ps1")
                    # helper 进度日志：固定路径写进 logs 目录，现场排障时可直接查看
                    log_path = os.path.join(ns.BASE_DIR, "logs", "restart_helper.log")
                    try:
                        os.makedirs(os.path.dirname(log_path), exist_ok=True)  # 确保 logs 目录存在
                    except OSError:
                        log_path = restart_ps + ".log"  # 目录不可写时退回临时目录同级
                    # OTA（P2-16）：若存在待切换的升级包/回滚包，让 helper 在
                    # 「旧进程已退出、新实例拉起之前」完成 exe 替换 —— 这段窗口是
                    # Windows 下唯一能覆盖正在运行的 exe 的时机。
                    _swap = adminops.ota_pending_swap()
                    ps_body = adminops.build_restart_script(pid, exe, args, restart_ps,  # 生成辅助脚本
                                                   service_mode, task_mode, work_dir, log_path,
                                                   swap=_swap)
                    # 关键：必须以「带 BOM 的 UTF-8」写入。Windows PowerShell 5.1 读取无 BOM 的
                    # .ps1 时按系统 ANSI(GBK) 解析，脚本内的中文日志会乱码（实测 [helper 启动] → 乱码）。
                    with open(restart_ps, "w", encoding="utf-8-sig") as f:
                        f.write(ps_body)
                    # 解析 PowerShell 绝对路径：服务/SYSTEM 上下文 PATH 可能不完整，不能依赖裸命令名
                    ps_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                          "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
                    if not os.path.isfile(ps_exe):  # 罕见环境兜底走 PATH
                        ps_exe = "powershell"
                    # ==== v1.2.1 关键修复 ====
                    # 旧实现直接用 Popen(powershell, DETACHED_PROCESS)：实测在本进程 os._exit 后，
                    # helper 连第一行都来不及执行就被连带终止（临时目录残留 .ps1 即铁证），
                    # 表现为"点了立即重启，面板再也打不开"。
                    # 经隔离复现验证：必须经 cmd /c start 间接启动，helper 才能真正脱离父进程存活。
                    t0 = time.time()  # 记录启动时刻，用于就绪判定
                    # ==== v1.2.1 关键修复之二：剔除 PyInstaller 注入的 _PYI_* 环境变量 ====
                    # onefile 启动器用 _PYI_PARENT_PROCESS_LEVEL / _PYI_APPLICATION_HOME_DIR
                    # 向「子进程」传递状态。本进程（子进程）拉起 helper 后，helper 链路会把这些
                    # 变量一路继承给新实例，导致新实例误判自己已是"子进程"、跳过解包转而校验
                    # 父进程（powershell/cmd），从而报：
                    #   Security validation failure: parent process has different executable!
                    #   Security validation failure: failed to obtain executable path for parent process
                    # 并拒绝启动——这正是「点了重启再也起不来」的隐藏根因。
                    clean_env = {k: v for k, v in os.environ.items()  # 构造干净的环境副本
                                 if not k.startswith("_PYI") and not k.startswith("_MEI")}
                    # ---- 先清理历史残留 helper（某些场景 helper.ps1 自删失败会留在临时目录）----
                    try:
                        _now = time.time()
                        for _f in os.listdir(tempfile.gettempdir()):
                            if _f.startswith("ntp_restart_") and _f.endswith(".ps1"):
                                _full = os.path.join(tempfile.gettempdir(), _f)
                                _age = _now - os.path.getmtime(_full)
                                if _age > 3600:  # 超过 1 小时的残留才删，避免误删正在跑的
                                    try: os.remove(_full)
                                    except OSError: pass  # 预期：IO/网络/权限操作可能失败（端口被占/文件不存在/权限不足）
                    except OSError: pass  # 预期：IO/网络/权限操作可能失败（端口被占/文件不存在/权限不足）

                    # ---- 启动 helper（DETACHED_PROCESS 让 helper 真正脱离父进程存活）----
                    try:
                        subprocess.Popen(  # 创建子进程
                            ["cmd", "/c", "start", "", "/b", ps_exe,  # "" 为 start 的窗口标题占位，/b 不新建窗口
                             "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-File", restart_ps],
                            creationflags=subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
                            close_fds=True,
                            env=clean_env,  # 干净环境，避免新实例继承 PyInstaller 状态
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    except OSError:  # 预期：IO/网络/权限操作可能失败（端口被占/文件不存在/权限不足）
                        # 极少数 Windows Server 组策略会禁用 DETACHED_PROCESS（安全加固场景）。
                        # 降级方案：去掉 DETACHED_PROCESS，保留 CREATE_NEW_PROCESS_GROUP；
                        # 虽然不够"完全脱离"，但 cmd /c start 的间接启动 + _hard_exit 的硬退出
                        # 仍能让 helper 继续存活（实测有效，只是极端条件下概率性丢启动）。
                        logging.warning("DETACHED_PROCESS 被禁用，降级为普通 Popen + CREATE_NEW_PROCESS_GROUP")
                        subprocess.Popen(
                            ["cmd", "/c", "start", "", "/b", ps_exe,
                             "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-File", restart_ps],
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                            close_fds=True,
                            env=clean_env,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )

                    # 确认 helper 已就绪（首行日志落盘）再退出，消除"helper 尚未启动"的竞态
                    _helper_ready = False
                    for _ in range(25):  # 最多等待 5 秒
                        time.sleep(0.2)
                        try:
                            if os.path.isfile(log_path) and os.path.getmtime(log_path) >= t0 - 1:  # 日志已刷新
                                _helper_ready = True
                                break  # 结束当前循环
                        except OSError:
                            pass
                    if not _helper_ready:
                        logging.warning("重启 helper 在 5 秒内未就绪，继续退出（极端场景下可能重启失败，"
                                        "请检查 %s 日志）", log_path)
                    logging.info("面板触发服务重启：helper=%s，exe=%s，模式=%s", restart_ps, exe,
                                 "SCM 服务" if service_mode else ("计划任务" if task_mode else "独立进程"))
                    if service_mode or task_mode:
                        # 服务/任务模式：以非零码退出，让 SCM 恢复策略 / 计划任务 RestartOnFailure
                        # 成为兜底看门狗——即使 helper 脚本未能执行，监管器也会自动拉起新实例
                        ns._hard_exit(1)  # 硬退出（跳过 Python finally，让外部监管器兜底拉起）
                    else:
                        ns._hard_exit(0)  # 独立模式无监管器，正常退出由 helper 的 Start-Process 拉起
                except Exception as e:
                    logging.error("面板重启线程异常：%s", e)
            threading.Thread(target=_delayed_restart, daemon=True).start()  # 创建并启动线程（终止由 os._exit 兜底）
            self._send_json(200, {"ok": True, "message": "已触发重启，服务恢复后页面将自动刷新"})
            return True

        # ---- 网络结构：上游「立即请求」（POST，面板右键菜单触发，写入待请求集合并唤醒 sync_loop）----
        if p.path == "/api/upstream/request":
            content_length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(content_length).decode("utf-8") if content_length else "{}"
            try:
                data = json.loads(raw) if raw.strip() else {}  # 优先按 JSON 解析
            except ValueError:  # JSON 解析失败
                data = {k: v[0] for k, v in parse_qs(raw).items()}  # 退化为 urlencoded 解析
            host = (data.get("host") or "").strip()  # 待立即请求的上游地址
            servers = [s.strip() for s in ns.cfg["upstream_servers"].split(",") if s.strip()]  # 上游白名单
            if not host:
                self._send_json(200, {"ok": False, "error": "缺少 host 参数"})
                return True
            if host not in servers:  # 仅允许对配置内的上游发起立即请求（防止探测任意地址）
                self._send_json(200, {"ok": False, "error": "host 不在已配置的上游列表中"})
                return True
            ns._force_sync_hosts.add(host)  # 写入待请求集合
            ns._force_sync_event.set()  # 唤醒 sync_loop 立即处理（秒级生效）
            logging.info("面板触发上游立即请求: %s (IP=%s)", host, self.client_address[0])
            ns.audit_log("上游立即请求", "手动触发对 %s 的立即同步" % host, self.client_address[0])  # 写审计日志
            self._send_json(200, {"ok": True, "host": host})
            return True

        # ---- 更新客户端备注（POST，备注持久化到 clients 表 note 字段）----
        # v1.2.12 起面板的编辑入口已统一到「客户端管理 → 纯授时设备」，走的是
        # POST /api/managed-clients/device_note（JSON 报文，与本页其余动作风格一致）。
        # 本条路由保留不动：它是既有的对外接口，可能有现场脚本在用；删除对使用者是破坏性变更。
        if p.path.startswith("/api/clients/") and p.path.endswith("/note"):
            ip = unquote(p.path[len("/api/clients/"):-len("/note")])  # 提取并 URL 解码客户端 IP
            content_length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(content_length).decode("utf-8") if content_length else "{}"
            try:
                data = json.loads(raw) if raw.strip() else {}  # 优先按 JSON 解析
            except ValueError:  # JSON 解析失败
                data = {k: v[0] for k, v in parse_qs(raw).items()}  # 退化为 urlencoded 解析
            note = str(data.get("note", ""))[:200]  # 备注文本（限长 200 字符，防止滥用）
            try:
                with storage._db_conn() as c:  # 使用自定义连接上下文管理器（退出时提交并关闭，修复 Windows 文件锁泄漏）
                    c.execute("UPDATE clients SET note = ? WHERE ip = ?", (note, ip))  # 执行 SQL 语句：更新备注
                self._send_json(200, {"ok": True, "ip": ip})
                logging.info("更新客户端备注: %s (IP=%s)", ip, self.client_address[0])
            except Exception as e:
                self._send_json(200, {"ok": False, "error": str(e)})
            return True

        # ---- NTP 测试：手动填入域名/IP，验证 NTP 报文能否送达，并可立即用测量结果校时 ----
        # 该路由位于鉴权闸门之后，未登录不可调用；入参在 ntp_manual_test 内做严格校验与钳制。
        if p.path == "/api/ntp/test":
            content_length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(content_length).decode("utf-8") if content_length else "{}"
            try:
                data = json.loads(raw) if raw.strip() else {}  # 优先按 JSON 解析
            except ValueError:  # JSON 解析失败
                data = {k: v[0] for k, v in parse_qs(raw).items()}  # 退化为 urlencoded 解析
            apply_sync = str(data.get("apply", "")).lower() in ("1", "true", "yes", "on")  # 是否请求立即校时
            out = report.ntp_manual_test(data.get("host", ""),  # 目标域名或 IP
                                  port=data.get("port", 123),  # 目标端口
                                  samples=data.get("samples", 4),  # 采样次数
                                  timeout=data.get("timeout", 3.0),  # 单次超时
                                  apply_sync=apply_sync,  # 是否立即校时
                                  client_ip=self.client_address[0])  # 调用方 IP（审计用）
            self._send_json(200, out)  # 显式声明 UTF-8，保证中文提示不乱码
            return True
        return False  # 未匹配任何路由，交给调用方统一出 404

    def _post_activate(self, p):
        """/api/activate 处理：授权码激活与 .lic 文件上传两条分支。

        本方法由 do_POST 调用，逻辑为**纯搬移**，未作任何语义改动。
        """
        content_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_length)
        content_type = self.headers.get("Content-Type", "")

        # ---- 授权文件上传（multipart/form-data）----
        # 必须走本模块自研的 _multipart_parts：标准库 cgi 在 Python 3.13 已被移除，
        # 用它会 ImportError 崩在请求处理里（前端只看到"网络错误"），
        # 而这颗雷只在"有人上传文件"时才引爆 —— 本分支曾漏改（v1.4.4 现场缺陷）。
        if content_type.startswith("multipart/form-data"):
            parts = _multipart_parts(raw_body, content_type)  # 解析 multipart 表单
            if "license_file" not in parts:
                self._send_json(200, {"ok": False, "error": "未找到 license_file 字段"})
                return
            filename, blob = parts["license_file"]  # 取出文件名与内容
            if not filename:
                self._send_json(200, {"ok": False, "error": "未选择文件"})
                return
            token = blob.decode("utf-8", "replace").strip()
            data = ns.decrypt_license(token)
            if not data:
                self._send_json(200, {"ok": False, "error": "License 文件无效或已被篡改"})
                logging.warning("License 文件解密失败 (IP=%s)", self.client_address[0])
                return
            mc = licensing.get_machine_code()
            if data.get("machine_code") != mc:
                self._send_json(200, {"ok": False, "error": f"License 文件机器码不匹配（本机：{mc}）"})
                logging.warning("License 文件机器码不匹配 (IP=%s, 本机=%s, 文件=%s)", self.client_address[0], mc, data.get("machine_code"))
                return
            auth_code = data.get("auth_code", "")
            valid, msg, expire_date = ns.verify_auth_code(mc, auth_code)
            if valid:
                # .lic 文件里带有授权工具填写的「授权编号」「客户名称」，一并落盘供面板展示
                licensing.save_activation(auth_code, expire_date,
                                          data.get("license_id", ""),
                                          data.get("customer", ""))
                ns.start_ntp_service()
                modbus.start_modbus_service()
                self._send_json(200, {"ok": True, "message": msg})
                logging.info("License 文件激活成功: %s (IP=%s)", msg, self.client_address[0])
                ns.audit_log("授权激活", f"License 文件激活成功（到期 {expire_date}）", self.client_address[0])  # 写审计日志
            else:
                self._send_json(200, {"ok": False, "error": msg})
                logging.warning("License 文件激活失败: %s (IP=%s)", msg, self.client_address[0])
            return

        # ---- 授权码方式（application/x-www-form-urlencoded / application/json）----
        body = raw_body.decode("utf-8")
        params = parse_qs(body)
        auth_code = params.get("auth_code", [""])[0].strip()

        if not auth_code:
            self._send_json(200, {"ok": False, "error": "请输入授权码"})
            return

        mc = licensing.get_machine_code()
        valid, msg, expire_date = ns.verify_auth_code(mc, auth_code)

        if valid:
            # 授权码本身不含授权编号/客户名称：传 None 表示沿用已有值，
            # 这样用授权码续期不会把先前 .lic 激活带来的客户信息抹掉。
            licensing.save_activation(auth_code, expire_date)
            ns.start_ntp_service()
            modbus.start_modbus_service()
            self._send_json(200, {"ok": True, "message": msg})
            logging.info("授权激活成功: %s (IP=%s)", msg, self.client_address[0])
            ns.audit_log("授权激活", f"授权码激活成功（到期 {expire_date}）", self.client_address[0])  # 写审计日志
        else:
            self._send_json(200, {"ok": False, "error": msg})
            logging.warning("授权激活失败: %s (IP=%s, code_sha256=%s)", msg, self.client_address[0],
                            hashlib.sha256(auth_code.encode("utf-8", "ignore")).hexdigest()[:12])
        return


    def _post_login(self, p):
        """/api/login 处理：口令校验、TOTP 二阶段、失败锁定与会话建立。

        本方法由 do_POST 调用，逻辑为**纯搬移**，未作任何语义改动。
        """
        client_ip = self.client_address[0]
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8")
        params = parse_qs(body)
        username = params.get("username", [""])[0]
        password = params.get("password", [""])[0]

        # 登录失败锁定检查
        if webauth._is_login_locked(client_ip):
            self._send_json(429, {"ok": False, "error": "登录尝试过多，请稍后再试"})
            logging.warning("面板登录被锁定: 用户=%s, IP=%s", username, client_ip)
            return

        # verify_user 同时给出"口令对不对"和"他是什么角色"（None=不通过）。
        # 角色写进会话，后续请求按 ns.ROLE_* 阶梯判定，无需每次登录都查库。
        _login_role = webauth.verify_user(username, password)  # 校验并取角色
        # ---- 第二因子（TOTP）：口令正确、且该账号启用了双因素时，必须再验一次动态码 ----
        # 关键顺序：必须在 create_session 之前拦住 —— 放在后面就等于"有没有第二因子
        # 都能拿到会话"，那这个功能纯属装饰。
        if _login_role and webauth.totp_required(username):
            _totp_code = params.get("totp", [""])[0]
            if not _totp_code:
                self._send_json(401, {"ok": False, "need_totp": True,
                                      "error": "该账号已启用双因素认证，请输入动态验证码"})
                return
            if not webauth.totp_check(username, _totp_code):
                webauth._record_login_failure(client_ip)
                self._send_json(401, {"ok": False, "need_totp": True,
                                      "error": "动态验证码不正确（请确认手机时间已自动同步）"})
                logging.warning("面板登录动态码校验失败: 用户=%s, IP=%s", username, client_ip)
                return
        if _login_role:
            token = webauth.create_session(username, _login_role)
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            # Cookie 安全属性：HttpOnly 防 XSS 窃取；SameSite=Strict 收紧跨站携带；
            # Secure 仅在**本次连接确实是 TLS** 时追加。不能只看配置开关：
            # 配置开了 HTTPS 但进程仍以 HTTP 运行（如启动后热改配置、证书回落）时，
            # 明文响应里带 Secure 的 Cookie 会被浏览器直接丢弃，表现为
            # "登录成功后又回到登录页"，现场极难定位。
            try:
                import ssl as _ssl_mod
                _conn_is_tls = isinstance(self.connection, _ssl_mod.SSLSocket)
            except Exception:
                _conn_is_tls = False
            secure_flag = "; Secure" if _conn_is_tls else ""
            self.send_header(
                "Set-Cookie",
                f"ntp_session={token}; HttpOnly; Path=/; "
                f"Max-Age={int(ns.cfg.get('session_timeout', 43200))}; SameSite=Strict{secure_flag}",
            )
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))
            logging.info("面板登录成功: 用户=%s, IP=%s", username, client_ip)
            if webauth._is_super_admin(username):
                # 超级管理员登录属敏感事件：审计日志显著标记，便于追溯现场恢复操作
                ns.audit_log("超级管理员登录", "现场恢复账号登录成功", client_ip)  # 写审计日志
                logging.warning("超级管理员（现场恢复账号）登录成功: IP=%s", client_ip)
        else:
            webauth._record_login_failure(client_ip)  # 记录失败
            # 如果达到上限，在日志中提示
            if webauth._is_login_locked(client_ip):
                logging.warning("面板登录失败次数过多已锁定: 用户=%s, IP=%s", username, client_ip)
            self._send_json(401, {"ok": False, "error": "用户名或密码错误"})
            logging.warning("面板登录失败: 用户=%s, IP=%s", username, client_ip)
        return


    def _post_managed_clients(self, p):
        """/api/managed-clients/ 前缀下的客户端档案与策略下发（134 行，本方法内再细分）。

        本方法由 do_POST 调用，逻辑为**纯搬移**，未作任何语义改动。
        """
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(content_length) if content_length else b"{}"
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("payload 不是 JSON 对象")
        except (ValueError, UnicodeDecodeError) as e:
            self._send_json(400, {"ok": False, "error": "bad_payload",
                                        "detail": str(e)})
            return
        op = p.path.rsplit("/", 1)[-1]  # 动作名
        ip = self.client_address[0]
        machines = req.get("machines") or []
        if not isinstance(machines, list):
            machines = []
        machines = [str(m).strip() for m in machines if str(m).strip()]

        if op == "upgrade":  # 下发升级：只写"目标版本"，由心跳自动带给客户端（幂等）
            pkg = clients._client_pkg_info()
            if not pkg:
                self._send_json(400, {"ok": False, "error": "no_pkg",
                                            "detail": "中心未部署升级包，请先把 NTPClient.exe 放入升级包目录"})
                return
            if not machines:
                self._send_json(400, {"ok": False, "error": "no_target",
                                            "detail": "未选择任何客户端"})
                return
            done = clients._client_set_target(machines, pkg["version"])
            ns.audit_log("下发客户端升级", "目标版本 %s，共 %d 台" % (pkg["version"], len(done)), ip)
            logging.warning("面板下发客户端升级：v%s → %d 台", pkg["version"], len(done))
            self._send_json(200, {"ok": True, "version": pkg["version"],
                                        "count": len(done), "machines": done})
            return

        if op == "cancel":  # 撤销升级指令
            clients._client_clear_target(machines)
            ns.audit_log("撤销客户端升级", "共 %d 台" % len(machines), ip)
            self._send_json(200, {"ok": True, "count": len(machines)})
            return

        if op == "config":  # 下发配置：写入全局策略并递增版本号，客户端据此自动追平
            policy = {}
            for k in ("ntpserver", "synctime", "timeOffset", "heartbeat_interval",
                      "ntpserver_enabled", "ntpserver_port",
                      "modbus_enabled", "modbus_port", "modbus_unit_id", "modbus_base_addr"):
                if k in req and str(req[k]).strip() != "":
                    policy[k] = str(req[k]).strip()
            rev = clients._client_policy_set(policy)
            ns.audit_log("下发客户端配置", "版本 %d：%s" % (rev, json.dumps(policy, ensure_ascii=False)), ip)
            logging.info("面板下发客户端配置 rev=%d：%s", rev, policy)
            self._send_json(200, {"ok": True, "rev": rev, "policy": policy})
            return

        if op == "name":  # 修改客户端显示名称（空串=恢复为自定义名称/主机名）
            mc = str(req.get("machine_code") or "").strip()
            name = str(req.get("name") or "")[:64]
            if not mc:
                self._send_json(400, {"ok": False, "error": "no_machine_code"})
                return
            if not clients._client_name_set(mc, name):
                self._send_json(404, {"ok": False, "error": "not_found",
                                            "detail": "该客户端尚未注册"})
                return
            ns.audit_log("修改客户端显示名称", "%s → %r" % (mc, name), ip)
            self._send_json(200, {"ok": True, "machine_code": mc, "name": name.strip()})
            return

        if op == "delete":  # 移除记录（不影响终端上运行的客户端本身）
            clients._client_delete(machines)
            ns.audit_log("移除受管客户端", "共 %d 台" % len(machines), ip)
            self._send_json(200, {"ok": True, "count": len(machines)})
            return

        if op == "note":  # 保存备注
            mc = str(req.get("machine_code") or "").strip()
            note = str(req.get("note") or "")[:200]
            if mc:
                with storage._db_lock:
                    storage._db.execute("UPDATE managed_clients SET note=? WHERE machine_code=?", (note, mc))
                    storage._db.commit()
            self._send_json(200, {"ok": True})
            return

        # ---- 以下三个动作针对"纯授时设备"（没装客户端、只取时间的那类，v1.2.12）----
        # 它们与上面的机器码操作共用同一路由前缀：本页就是"终端管理"视图，
        # 两类终端放一个页面里操作，运维不必在两个页面之间来回切换。
        if op == "device_acl":  # 单台设备：允许 / 拒绝 / 恢复跟随全局模式
            dev_ip = str(req.get("ip") or "").strip()
            acl = str(req.get("acl") or "").strip().lower()
            if not dev_ip:
                self._send_json(400, {"ok": False, "error": "no_ip"})
                return
            if acl not in ("", "allow", "deny"):
                self._send_json(400, {"ok": False, "error": "bad_acl",
                                            "detail": "acl 只能取 '' / allow / deny"})
                return
            if not clients._device_acl_set(dev_ip, acl):
                self._send_json(404, {"ok": False, "error": "not_found",
                                            "detail": "该设备不在记录中（它还没向本机请求过时间）"})
                return
            word = {"allow": "允许授时", "deny": "拒绝授时", "": "恢复跟随全局模式"}[acl]
            ns.audit_log("设备访问控制", "%s → %s" % (dev_ip, word), ip)
            logging.warning("面板设置设备访问控制：%s → %s", dev_ip, word)
            self._send_json(200, {"ok": True, "ip": dev_ip, "acl": acl,
                                        "acl_mode": ntp_udp._ntp_acl_mode()})
            return

        if op == "acl_mode":  # 全局模式：off / deny（黑名单）/ allow（白名单）
            mode = str(req.get("mode") or "").strip().lower()
            if mode not in ("off", "deny", "allow"):
                self._send_json(400, {"ok": False, "error": "bad_mode",
                                            "detail": "mode 只能取 off / deny / allow"})
                return
            # 复用统一的配置保存通道：它会自动备份旧配置、写审计日志、热更新内存配置
            ok, err, _need_restart = adminops.api_config_save({"ntp_acl_mode": [mode]}, client_ip=ip)
            if not ok:
                self._send_json(400, {"ok": False, "error": "save_failed",
                                            "detail": err})
                return
            ntp_udp._ntp_acl_refresh(force=True)  # 立即刷新，面板点完即生效
            self._send_json(200, {"ok": True, "mode": mode,
                                        "stats": clients._pure_device_stats()})
            return

        if op == "device_note":  # 设备备注（身份识别：这台是谁、装在哪）
            dev_ip = str(req.get("ip") or "").strip()
            note = str(req.get("note") or "")[:200]
            if not dev_ip:
                self._send_json(400, {"ok": False, "error": "no_ip"})
                return
            try:
                with storage._db_lock:
                    cur = storage._db.execute("UPDATE clients SET note = ? WHERE ip = ?", (note, dev_ip))
                    storage._db.commit()
                    changed = cur.rowcount
            except sqlite3.Error as e:
                self._send_json(500, {"ok": False, "error": "db_error",
                                            "detail": str(e)})
                return
            if not changed:
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            ns.audit_log("设备备注", "%s → %s" % (dev_ip, note or "（清空）"), ip)
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"ok": False, "error": "unknown_op", "op": op})
        return


    def _post_password_change_routes(self, p) -> bool:
        """强制改密期间仍需放行的路由（logout / 跳过改密 / 提交新密码 等）。位于 must_change_password 关卡**之前**，因此必须在登录关卡后、改密关卡前处理。

        本方法由 do_POST 调用，逻辑为**纯搬移**，未作任何语义改动。

        :return: True = 已处理；False = 未匹配（交由后续分支处理）
        """
        if p.path == "/api/logout":
            token = self._get_session()
            if token:
                webauth.destroy_session(token)
            self._send_json(200, {"ok": True})
            return True

        # ---- 存储治理：POST /api/db/maintenance ----
        # 表单参数 action=vacuum|checkpoint|prune|backup（白名单在 storage.db_maintenance）
        # 为什么单独开一个入口，而不复用已有的 POST /api/db/vacuum 等：
        #   治理页要在一个卡片里放四个按钮，各发一次请求会让前端复制四份
        #   "发起-等待-刷新-报错"逻辑；统一入口后新增动作不必动前端骨架。
        #   既有的 /api/db/vacuum、/api/db/backup 保持不动（对外已发布，不能改契约）。
        if p.path == "/api/db/maintenance":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                action = parse_qs(body).get("action", [""])[0]
                # 清空表格内容不可逆：整条路由的角色是 OPERATOR，唯独这个动作单独要求 admin，
                # 避免现场运维账号一次误点就把历史记录全删掉（账号/客户端/策略不受影响）。
                if (action or "").strip().lower() == "clear" and \
                        not ns.role_at_least(self._current_role(), ns.ROLE_ADMIN):
                    self._send_json(403, {"ok": False, "error": "forbidden",
                                          "message": "清空表格内容需要管理员角色"})
                    logging.warning("越权清空数据表被拒: user=%s role=%s ip=%s",
                                    self._current_user(), self._current_role() or "(none)",
                                    self.client_address[0])
                    return True
                res = adminops.api_db_maintenance(action, self.client_address[0])
                self._send_json(200 if res.get("ok") else 400, res)
            except Exception as e:
                self._send_json(400, {"ok": False, "error": "参数错误：%s" % e})
            return True

        # ---- 告警静默：POST /api/alarm-silence ----
        # 表单参数 minutes=30&reason=夜间变更  → 静默 30 分钟
        # minutes=0  → 取消静默
        if p.path == "/api/alarm-silence":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(content_length).decode("utf-8") if content_length else ""
                params = parse_qs(body)
                minutes = int(params.get("minutes", ["0"])[0] or 0)
                reason = params.get("reason", [""])[0] or ""
                alarm.set_alarm_silence(minutes, reason, self.client_address[0])
                self._send_json(200, {"ok": True, "status": alarm.get_alarm_silence_status()})
            except Exception as e:
                self._send_json(400, {"ok": False, "error": "参数错误：%s" % e})
            return True

        # ---- 告警通道连通性体检：POST /api/alarm-channel/test ----
        # 改完 Webhook / SMTP 后点一下就能确认通不通，不必等真出故障才发现填错。
        if p.path == "/api/alarm-channel/test":
            try:
                self._send_json(200, {"ok": True, "channels": alarm.test_channels()})
            except Exception as e:
                self._send_json(500, {"ok": False, "error": str(e)})
            return True

        # ---- 跨机同步导入：带 HMAC 签名；apply=true 才会真的改本机运行配置 ----
        if p.path == "/api/replica/import":
            try:
                import json as _json
                n = int(self.headers.get("Content-Length", 0))
                payload = _json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
                apply_cfg = bool(payload.pop("apply", False))
                self._send_json(200, redundancy.import_replica(payload, apply=apply_cfg))
            except Exception as e:
                self._send_json(400, {"ok": False, "error": str(e)})
            return True

        # ---- 配置导入：multipart/form-data 上传 zip ----
        if p.path == "/api/config/import":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
                # 限制导入包大小（2MB）：防止超大文件拖慢 SQLite reload
                if content_length > 2 * 1024 * 1024:
                    self._send_json(413, {"ok": False, "error": "上传包过大（>2MB）"})
                    return True
                raw = self.rfile.read(content_length)
                result = adminops.api_config_import(raw, self.client_address[0])
                if result.get("ok"):
                    self._send_json(200, result)
                else:
                    self._send_json(400, result)
            except Exception as e:
                logging.error("配置导入异常：%s", e)
                self._send_json(500, {"ok": False, "error": "服务异常：%s" % e})
            return True

        # ---- 暂时跳过强制改密（仅本次会话有效，下次登录仍会提醒）----
        if p.path == "/api/skip-password-change":
            token = self._get_session()
            if token and token in webauth._sessions:
                webauth._sessions[token]["skip_pw_change"] = True  # 会话标记：本次不再强制改密
                self._send_json(200, {"ok": True})
                logging.info("用户选择暂时跳过改密 (IP=%s)，仅本次会话有效", self.client_address[0])
                ns.audit_log("跳过强制改密", "用户选择暂时跳过（本次会话有效）", self.client_address[0])  # 写审计日志
            else:
                self._send_json(401, {"error": "unauthorized"})
            return True

        # ---- 首次登录强制改密（改密接口本身不受 must_change_password 拦截）----
        if p.path == "/api/change-password":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            params = parse_qs(body)
            old_pw = params.get("old_password", [""])[0]
            new_pw = params.get("new_password", [""])[0]
            # 超级管理员会话：免校验当前密码（现场密码遗忘时重置用）
            _sess = webauth._sessions.get(self._get_session() or "", {})  # 当前会话对象
            _is_super = webauth._is_super_admin(_sess.get("username", ""))  # 是否超级管理员会话
            # ---- 目标账号：默认会话本人；指定他人即"重置他人口令"，属管理动作 ----
            _me = (_sess.get("username") or "").strip()  # 当前登录账号
            target = (params.get("username", [""])[0] or "").strip() or _me  # 目标账号
            if target != _me:
                # 路由级只要求"已登录"，跨账号重置在这里另查管理员，
                # 否则任意只读账号都能改掉管理员口令（提权）。
                if not ns.role_at_least(self._current_role(), ns.ROLE_ADMIN):
                    self._send_json(403, {"ok": False, "error": "重置他人密码需要管理员角色"})
                    logging.warning("越权重置他人密码被拒: by=%s target=%s IP=%s",
                                    _me, target, self.client_address[0])
                    return True
            elif not _is_super and not webauth.check_credentials(_me, old_pw):
                # 自改密必须验旧口令（防止他人趁默认密码窗口期改密）；超管会话豁免
                self._send_json(200, {"ok": False, "error": "当前密码不正确"})
                logging.warning("改密失败：当前密码错误 (IP=%s)", self.client_address[0])
                return True

            # 复杂度校验：与「新建用户」共用同一把尺子（webauth.check_password_strength），
            # 避免两处各写一遍、只改一处，出现"改密严格、建号宽松"的侧门。
            ok_pw, pw_msg = webauth.check_password_strength(new_pw)
            if not ok_pw:
                self._send_json(200, {"ok": False, "error": pw_msg})
                return True

            # 落库：库内用户写 users 表；内置引导账号仍写回 config.ini（保持历史行为）
            if webauth.get_user(target) is not None:
                ok, msg = webauth.set_user_password(target, new_pw)  # 重置库内账号口令
                if not ok:
                    self._send_json(200, {"ok": False, "error": msg})
                    return True
            else:
                pw_norm = webauth.normalize_password(new_pw)
                ok, err, _ = adminops.api_config_save({"admin_password": [pw_norm]}, client_ip=self.client_address[0])
                if not ok:
                    self._send_json(200, {"ok": False, "error": err or "保存失败"})
                    return True

            # 改密后销毁**该账号**的其他会话（只保留当前会话），防止旧会话被继续使用
            current = self._get_session()
            with webauth._session_lock:
                for t in [t for t in webauth._sessions
                          if t != current and webauth._sessions[t].get("username") == target]:
                    del webauth._sessions[t]  # 删除字典键值
            webauth._delete_admin_initial_pw_manifest()  # 改密成功后销毁明文初始口令清单
            self._send_json(200, {"ok": True})
            logging.info("密码已修改 (target=%s by=%s IP=%s 超管=%s)，该账号其他会话已注销",
                         target, _me, self.client_address[0], _is_super)
            ns.audit_log("修改密码",  # 写审计日志
                         f"账号 [{target}] 密码已修改（{'超级管理员重置' if _is_super else '本人改密'}），其他会话已注销",
                         self.client_address[0])
            return True

        # ---- 强制改密拦截所需的豁免判定已上移到 do_POST（见其内注释）----
        return False  # 未匹配，交给 do_POST 继续往下走

    def _conn_is_tls(self) -> bool:
        """当前连接是否为 TLS（决定回调/会话 Cookie 的 Secure 属性与默认回调协议）。"""
        try:
            import ssl as _ssl_mod
            return isinstance(self.connection, _ssl_mod.SSLSocket)
        except Exception:
            return False

    def _get_cookie_value(self, name: str) -> str:
        """从 Cookie 头读取指定名称的值（不存在返回空串）。"""
        raw = self.headers.get("Cookie", "") or ""
        for part in raw.split(";"):
            k, sep, v = part.strip().partition("=")
            if sep and k == name:
                return v
        return ""

    def _sso_login(self):
        """GET /auth/sso/login：生成 state/PKCE 并 302 跳转到统一认证平台。"""
        scheme = "https" if self._conn_is_tls() else "http"
        host = (self.headers.get("Host") or "").strip() or (
            "127.0.0.1:%d" % int(ns.cfg.get("http_port", 18080)))
        redirect_uri = str(ns.cfg.get("sso_redirect_uri", "") or "").strip()
        if not redirect_uri:
            redirect_uri = "%s://%s/auth/sso/callback" % (scheme, host)
        url, state, err = webauth.sso_start_login(redirect_uri)
        if not url:
            logging.warning("发起单点登录失败（IP=%s）：%s", self.client_address[0], err)
            self._redirect("/login?sso_error=" + quote(err))
            return
        secure = "; Secure" if self._conn_is_tls() else ""
        self.send_response(302)
        self.send_header("Location", url)
        self.send_header("Set-Cookie",
                         "ntp_sso_state=%s; HttpOnly; Path=/auth/sso; Max-Age=%d; SameSite=Lax%s"
                         % (state, webauth._SSO_PENDING_TTL, secure))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _sso_callback(self, p):
        """GET /auth/sso/callback：校验 state 与会话，建立面板登录会话并跳回首页。"""
        params = parse_qs(p.query)
        _code = (params.get("code") or [""])[0]
        _state = (params.get("state") or [""])[0]
        _error = (params.get("error") or [""])[0]
        _err_desc = (params.get("error_description") or [""])[0]
        state_cookie = self._get_cookie_value("ntp_sso_state")
        res = webauth.sso_handle_callback(_code, _state, state_cookie, _error, _err_desc)
        secure = "; Secure" if self._conn_is_tls() else ""
        if not res.get("ok"):
            msg = res.get("error") or "单点登录失败"
            logging.warning("单点登录失败（IP=%s）：%s", self.client_address[0], msg)
            self.send_response(302)
            self.send_header("Location", "/login?sso_error=" + quote(msg))
            self.send_header("Set-Cookie",
                             "ntp_sso_state=; HttpOnly; Path=/auth/sso; Max-Age=0; SameSite=Lax" + secure)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        username = res["username"]
        role = res["role"]
        token = webauth.create_session(username, role, sso=True)
        max_age = int(ns.cfg.get("session_timeout", 43200))
        self.send_response(302)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie",
                         f"ntp_session={token}; HttpOnly; Path=/; Max-Age={max_age}; SameSite=Strict{secure}")
        self.send_header("Set-Cookie",
                         "ntp_sso_state=; HttpOnly; Path=/auth/sso; Max-Age=0; SameSite=Lax" + secure)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        logging.info("单点登录成功: 用户=%s（角色 %s）, IP=%s", username, role, self.client_address[0])
        ns.audit_log("单点登录",
                     f"用户 [{username}] 通过 OIDC 登录成功（角色 {role}，sub={res.get('sub', '')}）",
                     self.client_address[0])

    def log_message(self, *args):
        """静默 BaseHTTPRequestHandler 默认的访问日志输出（避免污染主日志）"""
        pass

# ----------------------------------------------------------------------
# 给新手：网页面板的"开门"函数，由主程序开成后台线程一直跑。
# 流程：取设置的端口 → 需要时准备 HTTPS 证书 → 建立服务器 → 一直等着
# 处理浏览器请求 → 退出时关掉服务器。
# 关键分支：端口被占或没权限，会打印明确的错误原因并返回，不影响 NTP
# 报时；证书配了却不可用时，会明确告诉用户"实际跑的是 HTTP"。
# ----------------------------------------------------------------------
def http_loop():
    """启动 Web 监控面板 HTTP/HTTPS 服务（ThreadingHTTPServer，多线程处理请求）"""
    # 原 global _http_server —— 这些状态留在主模块，本函数按 ns.xxx 属性访问（详见本文件头约定）
    port = int(ns.cfg["http_port"])
    # ---- HTTPS：先准备证书，再绑端口 ----
    # 为什么把证书准备提到绑端口之前：准备失败会让面板回落 HTTP，而 main() 打印
    # 激活地址要用 webauth.panel_scheme()。若准备发生在绑端口之后，打印可能早于
    # 状态确定，日志会给出一个打不开的 https:// 地址（现场照着访问必失败）。
    scheme = "http"
    cert_pair = None
    if ns.cfg.get("http_tls_enabled", False):
        cert_pair = webauth._ensure_tls_cert()
        if cert_pair:
            scheme = "https"
        else:
            # 静默回落是缺陷：必须让运维看见"要求 HTTPS 但实际是 HTTP"以及后果
            logging.error(
                "已配置启用 HTTPS，但 TLS 证书不可用 —— 面板实际以 **HTTP 明文** 运行。"
                "原因：%s。请按 http:// 访问；按 https:// 访问将失败。",
                webauth.tls_fallback_reason() or "未知原因",
            )
    try:
        srv = ThreadingHTTPServer((ns.cfg["bind_addr"], port), Handler)
    except OSError as e:
        logging.error("无法启动监控面板：端口 %d 绑定失败 — %s", port, e)
        logging.error("可能原因：端口被占用或权限不足。请检查 config.ini http_port 设置。")
        import alarm
        alarm.infra_failure("面板端口绑定",
                            "HTTP %d 绑定失败：%s，监控面板与 /metrics 不可用" % (port, e))
        return
# ThreadingHTTPServer 句柄（http_loop() 创建，供 main.finally server_close）
    ns._http_server = srv  # 暴露给外部（main.finally 可调用 _http_server.server_close()）
    import alarm
    alarm.infra_recovered("面板端口绑定", "HTTP 端口已成功绑定，面板与 /metrics 恢复")
    if cert_pair:
        import ssl  # 局部导入 ssl 模块
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # 最低 TLS 1.2（淘汰不安全的旧版本）
        ctx.load_cert_chain(cert_pair[0], cert_pair[1])  # 加载证书与私钥
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)  # 包装为 TLS socket
    logging.info("监控面板已启动：%s://%s:%d", scheme, ns.cfg["bind_addr"], port)
    try:
        srv.serve_forever()
    except Exception as e:
        logging.error("监控面板异常退出: %s", e)
    finally:
        srv.server_close()
