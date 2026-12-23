# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】管"谁能进面板、进来后怎么保持登录"
# ======================================================================
# 什么时候用到：打开登录页输密码、每次点面板上的按钮、退出登录、
# 第一次使用被强制要求改密码，都会走这里。
# 大致流程：开机时 init_auth 把设置里的管理员密码算成一串不可逆的
# "指纹"存着 → 登录时把输入的密码也算一遍指纹来比对 → 通过后发一张
# 有时限的"通行证"，浏览器以后带着它就不用反复输密码 → 过期或退出时
# 把通行证作废。
# 几道安全判断：连续输错几次会暂时锁住；密码还是出厂默认值时，所有
# 页面强制跳到改密页；每次请求都要检查通行证有没有过期。
# 关键变量：_sessions 是那本"已发出的通行证"登记簿，_login_failures
# 记着各 IP 输错了几次。密码本身不会明文保存。
# ======================================================================
"""Web 面板认证与会话域（P3 拆分）：谁能进面板、进来之后怎么保持登录。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
    · 口令哈希 —— PBKDF2-HMAC-SHA256 + 每用户盐；旧 SHA-256 口令首次登录自动迁移；
    · 登录防护 —— 连续失败锁定、可信 IP 白名单（白名单内免锁定）；
    · 会话 —— 令牌创建 / 校验 / 销毁 / 过期清理 / 从 Cookie 提取；
    · 凭据校验 —— 管理员与超级管理员两条路径；
    · 首次强制改密 —— 口令仍是出厂默认值时，所有页面强制跳转改密页；
    · 自签 TLS —— 无证书时自动生成（面板可选 HTTPS）。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态（_sessions / _session_lock / _password_hash / _login_failures /
     _login_fail_lock）在本文件内是普通模块级全局；**域外一律以 `webauth.xxx` 访问**。
     `_sessions` 尤其危险：主模块若留一份，路由鉴权查的是空表，**所有人永远 401**，
     而登录接口返回的是成功（token 写进了本域那份）—— 零报错、现场无从下手；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx`；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。

■ 安全相关的两处设计（改动前请读完）
    · 口令比对必须走 `hmac.compare_digest`，不能用 `==`（后者会泄露比较长度，
      可被时序侧信道利用）；
    · 旧 SHA-256 口令只在**校验成功**后才重写为 PBKDF2 —— 校验失败就迁移等于
      给了攻击者一个"用任意输入重写口令哈希"的接口。
"""
import util_time  # 共享时间格式化工具（fmt_dt/fmt_stamp/parse_ts_arg），替代散落 strftime
import base64  # OIDC：Basic 认证头编码与 JWT base64url 解码
import hashlib  # 口令摘要（旧 SHA-256 迁移路径）+ API 令牌摘要
import hmac  # 口令比对恒定时间比较，防时序侧信道
import html  # OIDC 登录页按钮文字转义
import ipaddress  # 可信 IP 白名单与网段解析
import json  # OIDC：发现文档 / 令牌 / ID Token 声明解析
import logging
import os  # 证书目录与文件权限处理
import re  # 旧哈希格式识别
import secrets  # 首跑随机口令 / 会话令牌与盐（替代出厂共享默认口令 admin@123）
import socket  # 自签证书的 CN 取本机名
import sqlite3  # 用户表/令牌表的异常捕获
import subprocess  # L3：TLS 私钥 ACL 收紧（icacls 列表式调用）
import sys  # 平台判断（L3 仅 Windows 收紧 ACL）
import threading  # 会话表与登录失败计数的互斥锁
import time  # 会话过期与登录锁定窗口
import urllib.error  # OIDC：令牌端点 HTTP 错误读取
import urllib.parse  # OIDC：授权地址与表单参数编码
import urllib.request  # OIDC：发现文档 / 令牌 / JWKS / userinfo 请求
from datetime import datetime, timedelta, timezone  # 证书有效期与会话时间

import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import storage  # 存储域：用户表 / API 令牌表的唯一所有者（连接与 schema 都在那边）
# ---- 口令哈希：PBKDF2-HMAC-SHA256 ----
# 为什么换掉原先的无盐 SHA-256（两个独立缺陷）：
#   ① 无盐 → 同一口令在任何设备上产生完全相同的摘要，彩虹表可直接命中；
#      而本项目所有客户机出厂口令相同，一处破解即等于全部现场沦陷。
#   ② 单轮 SHA-256 可被 GPU 以每秒数十亿次的速度穷举，8 位口令秒破。
# PBKDF2 用「每用户随机盐 + 迭代拉伸」同时消除这两点。
# 存储格式自带算法与参数，将来再升级（例如换 Argon2）时便于识别与平滑迁移：
#     pbkdf2$sha256$<迭代次数>$<盐 hex>$<派生摘要 hex>
_PBKDF2_PREFIX = "pbkdf2$"     # 存储串前缀，用于识别 config.ini 里写的是明文还是摘要

_PBKDF2_ITERATIONS = 300000    # 迭代次数：开发机约 0.12 秒，现场老机器约 0.5~1 秒。

                               # 登录属低频操作，这点延迟可接受，换来爆破成本提升数十万倍。
# 历史遗留形态：config.ini 中直接写入的 64 位十六进制无盐 SHA-256 摘要
_LEGACY_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# 管理员口令的校验信息（启动时由 init_auth() 解析 config.ini 生成，内存中不驻留明文）
_password_hash = ""            # PBKDF2 存储串；兼容历史遗留的无盐 SHA-256 摘要

def is_pbkdf2_hash(value: str) -> bool:  # 定义函数 is_pbkdf2_hash()，判断配置值的形态
    """判断给定值是否已是 PBKDF2 存储串（供 init_auth 识别配置形态）。"""
    return bool(value) and value.startswith(_PBKDF2_PREFIX)

def pbkdf2_hash(password: str, iterations: int = _PBKDF2_ITERATIONS, salt: bytes = None) -> str:  # 定义函数 pbkdf2_hash()
    """把明文口令转换为 PBKDF2 存储串；salt 为 None 时随机生成（每次调用都不同）。"""
    if salt is None:
        salt = secrets.token_bytes(16)  # 128 位随机盐：同一口令在不同机器/不同次调用产生不同摘要
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)  # 迭代派生
    return "%ssha256$%d$%s$%s" % (_PBKDF2_PREFIX, iterations, salt.hex(), dk.hex())  # 返回自描述存储串

def pbkdf2_verify(password: str, stored: str) -> bool:  # 定义函数 pbkdf2_verify()
    """校验明文口令是否匹配 PBKDF2 存储串（常量时间比较，防时序攻击）。

    任何解析失败一律返回 False 而不抛异常：口令校验路径不应因配置串畸形而崩溃，
    否则一条写坏的配置就能让面板无法登录。
    """
    if not is_pbkdf2_hash(stored):
        return False  # 不是 PBKDF2 格式，交给调用方按其他形态处理
    try:  # 解析存储串（分隔为 5 段）
        _, algo, iter_text, salt_hex, digest_hex = stored.split("$")  # 拆分各字段
        iterations = int(iter_text)  # 迭代次数
        salt = bytes.fromhex(salt_hex)  # 盐
    except (ValueError, AttributeError):  # 字段数不对/非十六进制/迭代次数非数字
        return False  # 畸形串一律视为校验失败
    if algo != "sha256" or iterations <= 0:  # 条件判断：算法未知或迭代次数非法
        return False  # 拒绝，避免被畸形配置绕过
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)  # 现场派生
    return hmac.compare_digest(dk.hex(), digest_hex)  # 常量时间比较，防时序攻击

def verify_admin_password(pw_norm: str) -> bool:  # 定义函数 verify_admin_password()
    """校验已归一化的管理员明文口令（自动识别新老两种存储形态）。

    兼容是硬要求：现场既有的 config.ini 可能是明文，也可能被人手工填入旧摘要，
    两者都必须能登录 —— 否则「安全升级」直接变成把客户锁在门外。
    """
    if not _password_hash:
        return False  # 未配置口令
    if is_pbkdf2_hash(_password_hash):
        return pbkdf2_verify(pw_norm, _password_hash)  # 新形态：PBKDF2 校验
    # 历史遗留：配置中直接写入无盐 SHA-256 摘要，按老算法比对以保持可登录
    legacy = hashlib.sha256(pw_norm.encode("utf-8")).hexdigest()  # 旧算法摘要
    return hmac.compare_digest(legacy, _password_hash)  # 常量时间比较

def normalize_password(pw: str) -> str:
    """将密码中的全角字符转换为半角，并去除首尾空白。

    解决中文输入法在全角模式下输入 @ ! 等符号导致密码不匹配的问题。
    全角范围 U+FF01~U+FF5E 映射到半角 U+0021~U+007E。
    """
    if not pw:
        return ""
    result = []
    for ch in pw.strip():
        code = ord(ch)
        if 0xFF01 <= code <= 0xFF5E:
            result.append(chr(code - 0xFEE0))
        elif ch == '\u3000':  # 全角空格
            result.append(' ')
        else:
            result.append(ch)
    return ''.join(result)

# 登录失败记录：ip -> [timestamp, ...]
_login_failures = {}

_login_fail_lock = threading.Lock()

def _parse_trusted_ips(raw: str):
    """解析 trusted_ips 配置，返回 (精确 IP 集合, 网段列表)"""
    exact = set()
    networks = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                networks.append(ipaddress.ip_network(item, strict=False))
            else:
                exact.add(ipaddress.ip_address(item))
        except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
            logging.warning("trusted_ips 中存在无效地址/网段: %s", item)
    return exact, networks

_warned_trusted_empty = False


def _is_trusted_ip(client_ip: str) -> bool:
    """检查客户端 IP 是否在白名单中；空白名单=不启用白名单机制（允许所有来源）。"""
    global _warned_trusted_empty
    raw = ns.cfg.get("trusted_ips", "")
    if not raw or not raw.strip():
        if not _warned_trusted_empty:
            _warned_trusted_empty = True
            logging.info("trusted_ips 为空：未启用访问白名单，面板允许所有来源访问；"
                         "如需限制请在配置中填入管理机 IP/网段。")
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:  # 预期：外部输入（配置/参数/报文）格式错误
        return False
    exact, networks = _parse_trusted_ips(raw)
    if addr in exact:
        return True
    for net in networks:
        if addr in net:
            return True
    return False

def _is_login_locked(client_ip: str) -> bool:
    """检查该 IP 是否因登录失败过多被锁定"""
    max_fail = int(ns.cfg.get("login_max_fail", 5))
    lockout = int(ns.cfg.get("login_lockout_seconds", 300))
    if max_fail <= 0 or lockout <= 0:
        return False
    with _login_fail_lock:
        records = _login_failures.get(client_ip, [])
        cutoff = time.time() - lockout
        recent = [t for t in records if t > cutoff]
        _login_failures[client_ip] = recent
        return len(recent) >= max_fail

def _record_login_failure(client_ip: str):
    """记录一次登录失败"""
    with _login_fail_lock:
        _login_failures.setdefault(client_ip, []).append(time.time())

def _cleanup_login_failures():
    """清理过期的登录失败记录"""
    lockout = int(ns.cfg.get("login_lockout_seconds", 300))
    cutoff = time.time() - lockout
    with _login_fail_lock:
        for ip in list(_login_failures.keys()):
            _login_failures[ip] = [t for t in _login_failures[ip] if t > cutoff]
            if not _login_failures[ip]:
                del _login_failures[ip]

_sessions = {}                # 会话存储：token -> {"username": str, "expires": float(Unix时间戳)}

_session_lock = threading.Lock()  # 会话操作锁（多线程安全）

def create_session(username: str, role: str = None, sso: bool = False) -> str:
    """创建新会话并返回 64 字符的十六进制令牌（128 位随机数，碰撞概率极低）。

    role 为 None 时按管理员处理 —— 与拆域前"只有一个管理员账号"的行为一致，
    保证既有调用方（含测试）不传角色也能照常工作。
    sso=True 标记为单点登录会话：这类会话不使用本地口令，故豁免首次强制改密。
    """
    token = secrets.token_hex(32)  # 生成 256 位随机令牌
    with _session_lock:
        _sessions[token] = {
            "username": username,
            "role": (role or ns.ROLE_ADMIN).strip().lower(),
            "expires": time.time() + int(ns.cfg.get("session_timeout", 43200)),
        }
        if sso:
            _sessions[token]["sso"] = True
    return token


def get_session_username(token: str) -> str:  # 取会话所属用户名
    """返回会话对应的用户名；会话无效时返回空串。"""
    if not token:
        return ""
    with _session_lock:
        s = _sessions.get(token)
        return s.get("username", "") if s else ""


def get_session_role(token: str) -> str:  # 取会话角色
    """返回会话的角色；会话无效时返回空串（配合 ns.role_at_least 即为"拒绝"）。"""
    if not token:
        return ""
    with _session_lock:
        s = _sessions.get(token)
        return s.get("role", "") if s else ""

def validate_session(token: str) -> bool:
    """验证会话令牌是否有效（存在且未过期），过期会话自动清理"""
    if not token:
        return False
    with _session_lock:
        s = _sessions.get(token)
        if not s:
            return False
        # 检查是否过期
        if time.time() > s["expires"]:
            del _sessions[token]  # 过期则删除
            return False
        return True

def destroy_session(token: str):
    """销毁指定会话（用户注销时调用）"""
    with _session_lock:
        _sessions.pop(token, None)  # 弹出字典/列表元素

def cleanup_expired_sessions():
    """清理所有已过期的会话（定期调用，防止内存泄漏）"""
    with _session_lock:
        now = time.time()
        expired = [t for t, s in _sessions.items() if now > s["expires"]]
        for t in expired:
            del _sessions[t]

def get_session_from_cookie(cookie_header: str) -> str:
    """从 Cookie 头提取 session token"""
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        part = part.strip()
        if part.startswith("ntp_session="):
            return part[len("ntp_session="):]
    return None

_DEFAULT_ADMIN_PASSWORD = "admin@123"  # 出厂默认密码；命中则强制首次登录改密

# ---- 超级管理员（现场恢复账号）----
# 用途：现场管理员密码被修改后遗忘时，用此账号登录并重置密码。
# 安全说明：
# - 用户名以 SHA-256 摘要硬编码；口令以 **PBKDF2-HMAC-SHA256 存储串**硬编码，
#   源码与 exe 内均无明文，反编译也只能得到不可逆摘要；
# - 该账号不受"默认密码强制改密"约束（它不是默认账号）；
# - 凭据仅由供应商掌握，不写入手册；登录时审计日志会显著标记。
# - 明文只存在于 `01_系统源码/tests/_super_admin_local.py`（已由 .gitignore 排除），
#   供本机回归测试使用；该文件缺失时相关用例自动 skip，版本库内无任何明文。
#
# 为什么口令从无盐 SHA-256 换成 PBKDF2：摘要一旦随源码或 exe 外流，
# 单轮 SHA-256 可被 GPU 以每秒数十亿次穷举，弱口令分钟级即可还原；
# PBKDF2 把单次尝试成本抬高数十万倍，使离线爆破不再划算。
# 盐在此必须是**硬编码常量** —— 超管是全设备通用的现场恢复账号，
# 若用每机随机盐，换一台机器就登不进去，违背其存在目的。
_SUPER_ADMIN_USER_HASH = "4194d1706ed1f408d5e02d672777019f4d5385c766a8c6ca8acba3167d36a7b9"  # 超级管理员用户名 SHA-256（hash-only 存储）

_SUPER_ADMIN_PASSWORD_PBKDF2 = (  # 超级管理员口令 PBKDF2 存储串（pbkdf2$算法$迭代$盐$摘要）
    "pbkdf2$sha256$300000$44736eef8c9c27c53df910adab930968$"
    "fe1f4ee892f0a158573fd6bb002df010e841fb4fe22d6442e4058179123857a1"
)

def _is_super_admin(username: str) -> bool:
    """判断是否为超级管理员账号（常量时间比较，防时序探测 + 用户名 hash 隐藏）。

    传入的 username 先做 SHA-256 摘要，再与硬编码的用户名 hash 比对。
    这样即使 PyInstaller 打包进 exe，也无法通过 strings 反推出真实用户名。
    """
    user_hash = hashlib.sha256((username or "").strip().encode("utf-8")).hexdigest()  # 对输入用户名 hash
    return hmac.compare_digest(user_hash, _SUPER_ADMIN_USER_HASH)  # 常量时间比对 hash，而非明文

# ----------------------------------------------------------------------
# 给新手：登录页点"确定"后，最终由这个函数回答"账号密码对不对"。
# 它按设置里的管理员账号和普通用户账号分别核对密码指纹，并兼顾
# "连续输错要暂时锁住""密码还是出厂默认值要先改密"这些判断。
# 返回 True 才表示可以发通行证；返回 False 网页就提示登录失败。
# ----------------------------------------------------------------------
def check_credentials(username: str, password: str) -> bool:
    """验证用户名和口令是否匹配（布尔门面）。

    真正的判定逻辑在 verify_user()（它还会返回角色）—— 这里只是把它压成布尔，
    避免"能不能登录"这件事存在两份实现。需要角色时请直接调 verify_user()。
    """
    return verify_user(username, password) is not None

def must_change_password() -> bool:
    """判断当前是否需强制改密（H5）。

    改为基于显式标志 admin_pw_force_change：首次部署随机生成口令后由
    ensure_admin_password_first_run() 置 True，用户首次主动改密后由 adminops 清除。
    不再依赖"口令是否等于出厂默认"做推断 —— 那样一来出厂默认值一旦泄露就等于绕过强制改密。
    """
    return bool(ns.cfg.get("admin_pw_force_change", False))

def init_auth():
    """解析 config.ini 中的管理员口令，生成内存校验信息（明文不驻留）。

    自动识别三种配置形态，保证现场升级后一定能登录：
      ① PBKDF2 存储串（pbkdf2$...）—— 直接采用，配置里不再有明文；
      ② 旧的无盐 SHA-256 摘要（64 位 hex）—— 原样保留，验证时按老算法比对。
         注意：SHA-256 不可逆，无法自动转成 PBKDF2，只能保持兼容并告警；
      ③ 明文 —— 用随机盐现算 PBKDF2 存储串（本项目的常规形态）。
    """
    global _password_hash
    pw = normalize_password(ns.cfg.get("admin_password", ""))
    if not pw:
        logging.warning("面板登录密码未设置！请在 config.ini [auth] 配置 admin_password")
        return
    if is_pbkdf2_hash(pw):
        # 已是 PBKDF2 存储串：直接采用（把 config.ini 的密码改成该格式，明文即不再落盘）
        _password_hash = pw
    elif _LEGACY_SHA256_RE.match(pw):
        # 历史遗留的无盐 SHA-256 摘要：保留兼容，但摘要不可逆、无法就地升级
        _password_hash = pw
        logging.warning("config.ini 的 admin_password 是无盐 SHA-256 摘要形态，"
                        "建议改为明文（启动时自动转 PBKDF2）或直接写入 pbkdf2$ 存储串")
    else:
        # 明文：用随机盐现算 PBKDF2（盐随存储串一起存在内存，不落盘）
        _password_hash = pbkdf2_hash(pw)  # 面板口令的 PBKDF2 存储串
    logging.info("面板登录验证已启用（用户: %s）", ns.cfg.get("admin_user", "admin"))


def ensure_admin_password_first_run():
    """首次部署：管理员口令为空（或仍是历史出厂弱口令）时随机生成，并置强制改密标志。

    生成的一次性口令写入部署目录的 admin_initial_password.txt（仅本机可读，改密成功后自动删除），
    避免"出厂全网统一口令"被用来批量登录；登录后强制改密流程要求立即修改。
    """
    pw = normalize_password(ns.cfg.get("admin_password", ""))
    if pw and pw != _DEFAULT_ADMIN_PASSWORD:
        return  # 已设置自定义口令：保留既有口令，不触碰 force_change 标志
    new_pw = "Wn" + secrets.token_urlsafe(9) + "!9"  # 固定含字母/数字/符号，满足口令复杂度
    ns.cfg["admin_password"] = new_pw
    ns.cfg["admin_pw_force_change"] = True
    try:
        import config as _cfg  # 惰性导入，避免 config ↔ webauth 经 ntp_server 的循环依赖
        _cfg.persist_value("admin_password", new_pw)
        _cfg.persist_value("admin_pw_force_change", "true")
    except Exception as e:
        logging.warning("随机初始管理员口令补写失败（仅本次运行内存有效）: %s", e)
    _write_admin_initial_pw_manifest(new_pw)


def _admin_initial_pw_manifest_path():
    return os.path.join(getattr(ns, "DATA_DIR", "."), "admin_initial_password.txt")


def _write_admin_initial_pw_manifest(pw: str):
    """将一次性出厂初始口令写入本机部署清单（local-only），供实施人员首次登录使用。"""
    try:
        path = _admin_initial_pw_manifest_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write("# 本文件为出厂初始管理员口令，仅本地可读；首次登录后已强制改密，"
                    "请妥善保管或删除本文件\n")
            f.write(pw + "\n")
        _harden_private_key_acl(path)  # 收紧 DACL：仅 SYSTEM/管理员可读，避免明文主口令被低权限进程读取
        logging.warning("管理员初始口令已随机生成并写入本地部署清单 %s；"
                        "请实施人员首次登录后改密并删除该文件", path)
    except Exception as e:
        logging.warning("写入初始口令部署清单失败: %s", e)


def _delete_admin_initial_pw_manifest():
    """改密成功后删除本地部署清单（含明文初始口令），避免口令长期明文驻留磁盘。"""
    try:
        path = _admin_initial_pw_manifest_path()
        if os.path.exists(path):
            os.remove(path)
            logging.info("已删除初始口令部署清单（改密成功后）: %s", path)
    except Exception as e:
        logging.warning("删除初始口令部署清单失败（不阻断改密）: %s", e)


# ======================================================================
# 多用户与角色（RBAC）
#   角色常量与阶梯判据在主模块（ns.ROLE_VIEWER / ns.role_at_least），沿用
#   与 AUTH_* 相同的组织方式：共享常量的家在主模块。本域只负责回答三个问题
#   —— 用户是谁、口令对不对、他是什么角色。
#
#   刻意**不**把 config.ini 的 admin_user 搬进用户表：它是引导账号，必须在
#   「首次部署」「数据库被换掉/损坏」这两种情况下依然能登进去。若搬进库而库
#   又没了，客户会被永久锁在面板之外 —— 这是不可接受的失败模式。
#   代价是用户列表里看不到它，故 /api/users 会额外返回 builtin_admin 字段说明。
# ======================================================================

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_\-]{3,32}$")  # 用户名白名单：避免空格/中文/路径字符


def check_password_strength(password: str):
    """校验口令复杂度，返回 (是否合格, 提示语)。

    规则：至少 8 位，且同时包含字母与数字；不允许等于出厂默认口令。
    抽到本域是为了让「首次强制改密」与「新建用户」共用同一把尺子 ——
    两处各写一遍，迟早只改一处，于是出现"改密严格、建号宽松"的侧门。
    """
    pw = normalize_password(password or "")  # 归一化：全角转半角 + trim
    if len(pw) < 8 or not any(c.isalpha() for c in pw) or not any(c.isdigit() for c in pw):
        return False, "口令至少 8 位，且需同时包含字母和数字"
    if pw == _DEFAULT_ADMIN_PASSWORD:
        return False, "口令不能仍为出厂默认密码"
    return True, ""


def _db_ready() -> bool:
    """用户表/令牌表是否可用（DB 未初始化时降级为"没有额外账号"，而不是抛异常）。"""
    return getattr(storage, "_db", None) is not None


def list_users() -> list:
    """返回全部面板用户（不含口令摘要），供面板「用户管理」展示。"""
    if not _db_ready():
        return []
    try:
        with storage._db_lock:
            rows = storage._db.execute(
                "SELECT username, role, enabled, created_at, last_login, totp_enabled "
                "FROM users ORDER BY username").fetchall()
    except sqlite3.Error as e:
        logging.debug("读取用户表失败: %s", e)
        return []
    return [{"username": r[0], "role": r[1] or ns.ROLE_VIEWER, "enabled": bool(r[2]),
             "created_at": r[3], "last_login": r[4], "totp_enabled": bool(r[5])} for r in rows]


def get_user(username: str):
    """按用户名取单条用户记录（含口令摘要，仅供本域内部使用）；不存在返回 None。"""
    if not _db_ready():
        return None
    try:
        with storage._db_lock:
            row = storage._db.execute(
                "SELECT username, password_hash, role, enabled, totp_secret, totp_enabled "
                "FROM users WHERE username = ?", ((username or "").strip(),)).fetchone()
    except sqlite3.Error as e:
        logging.debug("查询用户失败: %s", e)
        return None
    if not row:
        return None
    return {"username": row[0], "password_hash": row[1], "role": row[2] or ns.ROLE_VIEWER,
            "enabled": bool(row[3]), "totp_secret": row[4], "totp_enabled": bool(row[5])}


def create_user(username: str, password: str, role: str):
    """新建面板用户。返回 (成功与否, 提示语)。"""
    u = (username or "").strip()
    if not _USERNAME_RE.match(u):
        return False, "用户名需为 3~32 位字母、数字、下划线或中划线"
    if role not in ns.ROLE_RANK:
        return False, "角色必须是 viewer / operator / admin"
    ok_pw, msg = check_password_strength(password)
    if not ok_pw:
        return False, msg
    if not _db_ready():
        return False, "数据库未就绪"
    if get_user(u) is not None:
        return False, "该用户名已存在"
    try:
        with storage._db_lock:
            storage._db.execute(
                "INSERT INTO users (username, password_hash, role, enabled, created_at) "
                "VALUES (?, ?, ?, 1, ?)",
                (u, pbkdf2_hash(normalize_password(password)), role, time.time()))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("新建用户失败: %s", e)
        return False, "写入数据库失败"
    return True, "创建成功"


def set_user_role(username: str, role: str):
    """修改用户角色。返回 (成功与否, 提示语)。"""
    if role not in ns.ROLE_RANK:
        return False, "角色必须是 viewer / operator / admin"
    if get_user(username) is None:
        return False, "用户不存在"
    try:
        with storage._db_lock:
            storage._db.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("修改用户角色失败: %s", e)
        return False, "写入数据库失败"
    return True, "角色已更新"


def set_user_password(username: str, password: str):
    """重置用户口令。返回 (成功与否, 提示语)。"""
    ok_pw, msg = check_password_strength(password)
    if not ok_pw:
        return False, msg
    if get_user(username) is None:
        return False, "用户不存在"
    try:
        with storage._db_lock:
            storage._db.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                                (pbkdf2_hash(normalize_password(password)), username))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("重置用户口令失败: %s", e)
        return False, "写入数据库失败"
    return True, "口令已重置"


def set_user_enabled(username: str, enabled: bool):
    """启用/停用用户（停用而非删除，保留审计痕迹）。返回 (成功与否, 提示语)。"""
    if get_user(username) is None:
        return False, "用户不存在"
    try:
        with storage._db_lock:
            storage._db.execute("UPDATE users SET enabled = ? WHERE username = ?",
                                (1 if enabled else 0, username))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("切换用户启用状态失败: %s", e)
        return False, "写入数据库失败"
    return True, "已启用" if enabled else "已停用"


def delete_user(username: str):
    """删除用户。返回 (成功与否, 提示语)。"""
    if get_user(username) is None:
        return False, "用户不存在"
    try:
        with storage._db_lock:
            storage._db.execute("DELETE FROM users WHERE username = ?", (username,))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("删除用户失败: %s", e)
        return False, "写入数据库失败"
    # 该用户的在线会话立即失效（否则"删了账号还能继续用"）
    with _session_lock:
        for t in [t for t, s in _sessions.items() if s.get("username") == username]:
            del _sessions[t]
    return True, "已删除"


def verify_user(username: str, password: str):
    """校验用户名+口令并返回其角色；不通过返回 None。

    判定顺序（先后有意义，不可调换）：
      ① 超级管理员（现场恢复账号）—— 用户名摘要比对极快，命中即短路；
      ② **注册在用户表里的账号** —— 存在性优先于口令：账号一旦存在，
         就只认它自己的口令，**不再回落到 config.ini 的引导账号**。
         否则"先建一个与 admin_user 同名的只读账号"就能变成提权漏洞；
         且被停用的账号必须在这里直接失败，不能顺着往下走。
      ③ 内置引导账号（config.ini 的 admin_user / admin_password）—— 角色固定 admin。
    """
    pw_norm = normalize_password(password)
    if _is_super_admin(username) and pbkdf2_verify(pw_norm, _SUPER_ADMIN_PASSWORD_PBKDF2):
        logging.warning("超级管理员（现场恢复账号）登录成功，请关注审计日志")
        return ns.ROLE_ADMIN

    user = get_user(username)
    if user is not None:
        if not user["enabled"]:
            logging.warning("账号已停用，拒绝登录: %s", user["username"])
            return None
        if user["password_hash"] and pbkdf2_verify(pw_norm, user["password_hash"]):
            _touch_last_login(user["username"])
            return user["role"]
        return None

    if _password_hash and user is None:
        expected_user = ns.cfg.get("admin_user", "admin")
        if hmac.compare_digest(username.strip(), expected_user) and verify_admin_password(pw_norm):
            logging.warning("内置管理员账号登录成功（账号: %s），请关注审计日志", expected_user)
            return ns.ROLE_ADMIN
    return None


def _touch_last_login(username: str):
    """记录最近登录时间（面板据它识别僵尸账号）；失败不影响登录本身。"""
    if not _db_ready():
        return
    try:
        with storage._db_lock:
            storage._db.execute("UPDATE users SET last_login = ? WHERE username = ?",
                                (time.time(), username))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.debug("更新最近登录时间失败: %s", e)


# ======================================================================
# API 访问令牌（免会话的机器凭证）
#   用途：外部平台（Zabbix / Ansible / 自研运维平台）调面板 API 时，
#   不可能先去模拟一次登录拿 Cookie。令牌让"被集成"这件事成立。
#   安全设计：
#     · 库里只存 SHA-256 摘要，明文仅在创建时返回一次 —— 库被拖走也不能直接调用；
#     · 令牌自带角色，**不**继承创建者权限，避免"某人升职后旧令牌跟着涨权限"；
#     · 可设有效期，面板显示"最近使用时间/来源 IP"以便清理僵尸令牌。
# ======================================================================

def _hash_token(plaintext: str) -> str:
    """令牌摘要（SHA-256）。令牌本身是 256 位随机数，无需加盐拉伸。"""
    return hashlib.sha256((plaintext or "").encode("utf-8")).hexdigest()


def create_api_token(name: str, role: str, expires_days: int = 0, created_by: str = ""):
    """签发一枚 API 令牌。返回 (成功与否, 提示语, 明文令牌)。

    明文只在本次返回中出现一次，之后库里只剩摘要 —— 面板上也只看得到前缀，
    这与"令牌泄露即失效"的处置方式相配（泄露了就吊销重发）。
    """
    if role not in ns.ROLE_RANK:
        return False, "角色必须是 viewer / operator / admin", ""
    nm = (name or "").strip()
    if not nm:
        return False, "请填写令牌用途名称", ""
    if not _db_ready():
        return False, "数据库未就绪", ""
    plaintext = "ntp_" + secrets.token_hex(24)  # 前缀便于在日志/代码里一眼认出
    try:
        exp = time.time() + int(expires_days) * 86400 if int(expires_days or 0) > 0 else None
        with storage._db_lock:
            storage._db.execute(
                "INSERT INTO api_tokens (name, token_hash, role, created_at, created_by, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (nm, _hash_token(plaintext), role, time.time(), created_by, exp))
            storage._db.commit()
    except sqlite3.Error as e:
        logging.error("签发 API 令牌失败: %s", e)
        return False, "写入数据库失败", ""
    return True, "令牌已签发（请立即复制，关闭后无法再次查看）", plaintext


def list_api_tokens() -> list:
    """列出全部令牌（只含摘要前缀，不含任何可用于鉴权的信息）。"""
    if not _db_ready():
        return []
    try:
        with storage._db_lock:
            rows = storage._db.execute(
                "SELECT id, name, token_hash, role, created_at, created_by, expires_at, "
                "last_used, last_ip FROM api_tokens ORDER BY id DESC").fetchall()
    except sqlite3.Error as e:
        logging.debug("读取令牌表失败: %s", e)
        return []
    out = []
    for r in rows:
        out.append({
            "id": r[0], "name": r[1], "prefix": "ntp_" + (r[2] or "")[:8],  # 仅供辨认，不可用于鉴权
            "role": r[3] or ns.ROLE_VIEWER, "created_at": r[4], "created_by": r[5],
            "expires_at": r[6], "last_used": r[7], "last_ip": r[8],
            "expired": bool(r[6] and time.time() > r[6]),
        })
    return out


def revoke_api_token(token_id: int):
    """吊销令牌。返回 (成功与否, 提示语)。"""
    if not _db_ready():
        return False, "数据库未就绪"
    try:
        with storage._db_lock:
            cur = storage._db.execute("DELETE FROM api_tokens WHERE id = ?", (int(token_id),))
            storage._db.commit()
            if cur.rowcount <= 0:
                return False, "令牌不存在"
    except (sqlite3.Error, ValueError, TypeError) as e:
        logging.error("吊销令牌失败: %s", e)
        return False, "写入数据库失败"
    return True, "令牌已吊销"


def verify_api_token(plaintext: str):
    """校验 API 令牌，返回 {"id", "name", "role"}；无效/过期返回 None。

    顺带更新"最近使用时间/来源 IP"，让面板能看出哪些令牌已经没人用了。
    """
    if not plaintext or not _db_ready():
        return None
    try:
        with storage._db_lock:
            row = storage._db.execute(
                "SELECT id, name, role, expires_at FROM api_tokens WHERE token_hash = ?",
                (_hash_token(plaintext),)).fetchone()
    except sqlite3.Error as e:
        logging.debug("校验令牌失败: %s", e)
        return None
    if not row:
        return None
    if row[3] and time.time() > row[3]:
        return None  # 已过期：按无效处理（过期的令牌不该还能用）
    return {"id": row[0], "name": row[1], "role": row[2] or ns.ROLE_VIEWER}


def touch_api_token(token_id: int, client_ip: str = ""):
    """记录令牌最近使用时间与来源 IP（失败不影响调用本身）。"""
    if not _db_ready():
        return
    try:
        with storage._db_lock:
            storage._db.execute("UPDATE api_tokens SET last_used = ?, last_ip = ? WHERE id = ?",
                                (time.time(), client_ip, int(token_id)))
            storage._db.commit()
    except (sqlite3.Error, ValueError, TypeError) as e:
        logging.debug("更新令牌使用记录失败: %s", e)


# ======================================================================
# 面板 API：用户管理 / 访问令牌（供 web 域的 /api/users、/api/tokens 调用）
#   与 report.api_status、adminops.api_config_get 同款组织方式：
#   业务数据由域自己组装，web 域只负责"解析入参 → 调本域 → 回响应"。
# ======================================================================

# 角色说明文案。键刻意用字面量而不是 ns.ROLE_* —— 本模块在 ntp_server 执行到
# 常量定义之前就已被 import，"模块级访问 ns 属性"会直接 AttributeError
# （这正是本域文件头纪律第 4 条：不得在导入期访问 ns 的任何属性）。
_ROLE_DESC = {
    "viewer": "只读：可查看状态、报表、日志，不能修改任何配置",
    "operator": "运维：可修改配置、下发客户端策略、执行 NTP 测试与重启",
    "admin": "管理员：在运维权限之外，还可管理用户与签发访问令牌",
}


def api_users_get() -> dict:
    """面板「用户管理」数据源：用户列表 + 角色说明 + 内置引导账号说明。"""
    return {
        "users": list_users(),
        "roles": [ns.ROLE_VIEWER, ns.ROLE_OPERATOR, ns.ROLE_ADMIN],
        "role_desc": dict(_ROLE_DESC),
        # 引导账号刻意不进用户表（见本域文件头说明），但必须让运维知道它存在，
        # 否则"为什么用户列表里没有 admin"会变成一个反复出现的困惑。
        "builtin_admin": ns.cfg.get("admin_user", "admin"),
        "builtin_admin_note": "内置引导账号（配置在 config.ini），不受本表管理；"
                              "用于数据库不可用时仍能登录面板，请勿依赖它做日常运维。",
        "current_user": ns.cfg.get("admin_user", "admin"),
    }


def api_users_post(params: dict, operator: str = "") -> tuple:
    """处理用户管理写操作。返回 (http_code, payload)。

    动作由 `action` 字段指定：create / set_role / set_password / set_enabled / delete。
    所有动作都写审计日志 —— 账号变更是最需要留痕的一类操作。
    """
    action = (params.get("action", [""])[0] or "").strip()
    username = (params.get("username", [""])[0] or "").strip()

    # 防自锁：不允许把自己停用/删除/降级。管理员把自己降成只读后，
    # 若现场只有这一个库内管理员，就再没人能改回来了。
    if action in ("set_enabled", "delete", "set_role") and username == operator:
        return 200, {"ok": False, "error": "不能对当前登录账号执行该操作（避免把自己锁在门外）"}

    if action == "create":
        role = (params.get("role", [""])[0] or "").strip()
        ok, msg = create_user(username, params.get("password", [""])[0], role)
    elif action == "set_role":
        role = (params.get("role", [""])[0] or "").strip()
        ok, msg = set_user_role(username, role)
    elif action == "set_password":
        ok, msg = set_user_password(username, params.get("password", [""])[0])
    elif action == "set_enabled":
        en = (params.get("enabled", ["1"])[0] or "1").strip() not in ("0", "false", "False")
        ok, msg = set_user_enabled(username, en)
    elif action == "delete":
        ok, msg = delete_user(username)
    else:
        return 200, {"ok": False, "error": "未知操作: %s" % (action or "(空)")}

    if ok:
        logging.info("用户管理操作成功: action=%s user=%s by=%s", action, username, operator)
        try:
            ns.audit_log("用户管理", f"{action} 用户 [{username}]：{msg}", operator)
        except Exception as e:
            logging.error("审计日志写入失败（用户管理），审计链可能不完整: %s", e)
    else:
        logging.warning("用户管理操作失败: action=%s user=%s by=%s 原因=%s",
                        action, username, operator, msg)
    return 200, {"ok": ok, "message": msg, "error": None if ok else msg}


def api_tokens_get() -> dict:
    """面板「访问令牌」数据源。"""
    return {
        "tokens": list_api_tokens(),
        "roles": [ns.ROLE_VIEWER, ns.ROLE_OPERATOR, ns.ROLE_ADMIN],
        "note": "令牌用于外部平台免登录调用面板 API（请求头 Authorization: Bearer <令牌>）。"
                "明文仅在签发时显示一次，请立即保存；库里只存不可逆摘要。",
    }


def api_tokens_post(params: dict, operator: str = "") -> tuple:
    """处理令牌签发/吊销。返回 (http_code, payload)。"""
    action = (params.get("action", [""])[0] or "create").strip()
    if action == "revoke":
        try:
            tid = int((params.get("id", ["0"])[0] or "0").strip())
        except (ValueError, TypeError):
            return 200, {"ok": False, "error": "令牌 ID 非法"}
        ok, msg = revoke_api_token(tid)
        if ok:
            logging.info("API 令牌已吊销: id=%s by=%s", tid, operator)
            try:
                ns.audit_log("吊销访问令牌", f"令牌 id={tid}", operator)
            except Exception as e:
                logging.error("审计日志写入失败（吊销令牌），审计链可能不完整: %s", e)
        return 200, {"ok": ok, "message": msg, "error": None if ok else msg}

    name = (params.get("name", [""])[0] or "").strip()
    role = (params.get("role", [ns.ROLE_VIEWER])[0] or ns.ROLE_VIEWER).strip()
    try:
        days = int((params.get("expires_days", ["0"])[0] or "0").strip())
    except (ValueError, TypeError):
        days = 0
    ok, msg, plaintext = create_api_token(name, role, days, created_by=operator)
    if ok:
        logging.info("API 令牌已签发: name=%s role=%s days=%s by=%s", name, role, days, operator)
        try:
            ns.audit_log("签发访问令牌", f"名称 [{name}] 角色 {role} 有效期 {days or '永久'} 天", operator)
        except Exception as e:
            logging.error("审计日志写入失败（签发令牌），审计链可能不完整: %s", e)
        # 明文只在此处返回一次；库里只有摘要
        return 200, {"ok": True, "message": msg, "token": plaintext}
    return 200, {"ok": False, "error": msg}


# 本域状态：最近一次 TLS 证书准备的失败原因（空串 = 未失败 / 未启用 HTTPS）。
# 为什么需要它：历史上证书准备失败后 _ensure_tls_cert() 只返回 None、面板静默回落
# HTTP，而 panel_scheme() 又只按配置开关返回 "https" —— 于是启动日志会打印一个
# 根本打不开的 https:// 地址，现场照着访问必然失败，且全程无告警。该状态让
# "要求 HTTPS 但实际是 HTTP"这件事可被查询（panel_scheme / cert_info 消费）。
_tls_fallback_reason = ""


def tls_fallback_reason() -> str:
    """返回最近一次 TLS 证书准备失败的原因；空串表示未失败（或根本没启用 HTTPS）。

    注意这是**本域**状态，不进 ns.cfg —— 它是运行期瞬时事实，不是用户配置。
    """
    return _tls_fallback_reason


def _set_tls_fallback(reason: str):
    """记录 TLS 回落原因（置空表示恢复正常）。"""
    global _tls_fallback_reason  # 允许改写本域 TLS 回落原因
    _tls_fallback_reason = reason or ""


def _harden_private_key_acl(key_path: str):
    """L3：TLS 私钥落盘后收紧 ACL，仅 SYSTEM 与管理员可读，避免低权限进程窃取。

    最佳实践是用 TPM/口令保护私钥；此处退而求其次先收紧 DACL（移除继承 +
    仅授予 SYSTEM/S-1-5-18 与 Administrators/S-1-5-32-544 完全控制）。
    失败（如当前进程权限不足、或非 Windows）仅告警不阻断启动。
    """
    if sys.platform != "win32":
        try:
            os.chmod(key_path, 0o600)  # Linux：私钥仅属主可读写
            logging.info("已收紧 TLS 私钥文件权限为 600: %s", key_path)
        except Exception as e:
            logging.warning("收紧 TLS 私钥文件权限失败（不阻断启动）: %s", e)
        return
    try:
        subprocess.run(
            ["icacls", key_path, "/inheritance:r",
             "/grant:r", "*S-1-5-18:(F)", "/grant:r", "*S-1-5-32-544:(F)"],
            capture_output=True, timeout=10, shell=False,
        )
        logging.info("已收紧 TLS 私钥文件 ACL（仅 SYSTEM/管理员）: %s", key_path)
    except Exception as e:
        logging.warning("收紧 TLS 私钥 ACL 失败（不阻断启动）: %s", e)


def _ensure_tls_cert():
    """确保 TLS 证书存在；未配置自定义证书时自动生成自签证书（有效期 10 年）。

    证书存放于 log_dir/certs/ 下；SAN 包含 localhost/127.0.0.1/主机名/本机出口 IP，
    保证局域网内用 IP 或主机名访问都不报错（浏览器仍会提示自签不受信，属预期）。

    :return: (cert_path, key_path) 或 None（生成失败）
    """
    cert_cfg = ns.cfg.get("http_tls_cert", "").strip()
    key_cfg = ns.cfg.get("http_tls_key", "").strip()
    # 用户提供了自定义证书：直接使用，不做生成
    if cert_cfg and key_cfg:
        if os.path.exists(cert_cfg) and os.path.exists(key_cfg):
            _set_tls_fallback("")  # 自定义证书就位：清掉上一次的回落原因
            return cert_cfg, key_cfg
        _set_tls_fallback("配置的 TLS 证书/私钥文件不存在: %s / %s" % (cert_cfg, key_cfg))
        logging.error("配置的 TLS 证书/私钥文件不存在: %s / %s", cert_cfg, key_cfg)
        return None
    # 自动生成自签证书
    cert_dir = os.path.join(ns.BASE_DIR, ns.cfg.get("log_dir", "logs"), "certs")
    cert_path = os.path.join(cert_dir, "ntp_panel.crt")
    key_path = os.path.join(cert_dir, "ntp_panel.key")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path  # 已生成过，直接复用
    try:
        from cryptography import x509  # 局部导入：仅启用 HTTPS 时才需要
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import ipaddress

        os.makedirs(cert_dir, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # 生成 2048 位 RSA 私钥
        # SAN 列表：本机所有可能的访问地址
        sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        try:
            sans.append(x509.DNSName(socket.gethostname()))  # 主机名
        except Exception:
            pass
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))  # 探测出口 IP（不发数据）
            sans.append(x509.IPAddress(ipaddress.ip_address(s.getsockname()[0])))  # 局域网 IP
            s.close()
        except Exception:
            pass
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NTP_Server Panel")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NTP_Server Panel")]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now.replace(year=now.year + 10))  # 10 年有效期
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(key, hashes.SHA256())
        )
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(  # 写入 PEM 私钥
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))  # 写入 PEM 证书
        _harden_private_key_acl(key_path)  # L3：私钥落盘后收紧 ACL
        logging.info("已生成面板自签 TLS 证书: %s（浏览器首次访问需确认信任）", cert_path)
        _set_tls_fallback("")  # 证书就位：清掉上一次的回落原因
        return cert_path, key_path
    except ImportError:
        _set_tls_fallback("未安装 cryptography 包，无法生成自签证书；"
                          "请改用 openssl/PowerShell 生成后通过「上传证书」导入")
        logging.error("启用 HTTPS 需要 cryptography 包，但当前环境未安装；面板回退为 HTTP")
        return None
    except Exception as e:
        _set_tls_fallback("生成自签 TLS 证书失败: %s" % e)
        logging.error("生成自签 TLS 证书失败: %s；面板回退为 HTTP", e)
        return None

def panel_scheme() -> str:
    """返回面板**实际生效**的访问协议（http/https），供日志与提示信息使用。

    为什么不能只看配置开关：配置 `tls_enabled=true` 但证书准备失败时，面板实际
    以 HTTP 运行；此时若按开关返回 "https"，启动日志就会打印一个根本打不开的地址
    （现场照着 https:// 访问必然失败，且全程无告警）。所以启用 HTTPS 时必须再
    确认没有记录到回落原因。
    """
    if not ns.cfg.get("http_tls_enabled", False):
        return "http"  # 根本没启用 HTTPS
    return "http" if _tls_fallback_reason else "https"  # 有回落原因 => 实际是 HTTP


# ======================================================================
# 双因素认证 TOTP（P2-13，v1.2.15 新增）
#
# ■ 为什么要有
#     本面板是"能改授时配置、能下发客户端、能重启服务"的入口。只靠一个口令，一旦
#     口令被撞库/复用/猜到，攻击者就能把整张网的时间改掉 —— 时间被改是工业现场
#     最难察觉、后果最广的一类攻击。TOTP（RFC 6238，手机动态验证码）是成本最低的
#     第二因子：现场运维不需要额外硬件，装个认证器 App 即可。
#
# ■ 为什么密钥存在**独立表** user_totp 而不是 users 表的列
#     users 表里一开始就留了 totp_secret / totp_enabled 两列，但**引导管理员刻意
#     不在 users 表里**（库损坏时仍要能登录，见 verify_user 的说明）。若 TOTP 只认
#     users 表，就等于"内置管理员永远无法启用二次验证"，而这恰恰是最该保护的那个账号。
#     故单开一张按用户名索引的表，两类账号一视同仁。
#
# ■ 防重放
#     认证器在同一 30 秒窗口内会显示同一个码。若只校验"码对不对"，被肩窥/截获的
#     码在窗口内可重用。故记录 last_step，拒绝本窗口及更早的一次性码。
# ======================================================================

_TOTP_STEP = 30      # RFC 6238 推荐步长（秒）
_TOTP_DIGITS = 6     # 6 位码（认证器 App 默认）
_TOTP_ISSUER = "NTP_Server"  # otpauth URI 里的发行方名（App 里显示的来源）
_TOTP_WINDOW = 1     # 允许前后各 1 个步长的时钟漂移（手机与服务器时间难免有偏差）

_TOTP_B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _b32_encode(raw: bytes) -> str:
    """base32 编码（不填充 '='）。认证器 App 只认 base32，不能直接用 hex。"""
    bits = "".join("{:08b}".format(b) for b in raw)
    pad = (-len(bits)) % 5
    bits += "0" * pad
    return "".join(_TOTP_B32_ALPHABET[int(bits[i:i + 5], 2)]
                   for i in range(0, len(bits), 5))


def _b32_decode(text: str) -> bytes:
    """base32 解码（容忍小写、空格、填充符）。非法字符直接忽略。"""
    s = "".join(ch for ch in (text or "").upper().replace(" ", "") if ch in _TOTP_B32_ALPHABET)
    bits = "".join("{:05b}".format(_TOTP_B32_ALPHABET.index(ch)) for ch in s)
    out = bytearray()
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        out.append(int(bits[i:i + 8], 2))
    return bytes(out)


def totp_generate_secret(nbytes: int = 20) -> str:
    """生成 base32 共享密钥（默认 20 字节 = 160 位，RFC 4226 推荐长度）。"""
    return _b32_encode(secrets.token_bytes(nbytes))


def totp_step(ts: float = None, step: int = _TOTP_STEP) -> int:
    """返回给定时刻所处的 TOTP 步号（Unix 时间 / 步长）。"""
    t = time.time() if ts is None else float(ts)
    return int(t // step)


def totp_code(secret: str, ts: float = None, step: int = _TOTP_STEP,
              digits: int = _TOTP_DIGITS) -> str:
    """按 RFC 6238 计算动态码（HMAC-SHA1，与所有主流认证器 App 兼容）。

    注：RFC 6238 允许 SHA-256/SHA-512，但认证器 App 默认都是 SHA-1，用别的会让
    现场"扫码后码永远不对"，因此固定 SHA-1。
    """
    key = _b32_decode(secret)
    if not key:
        return ""
    counter = totp_step(ts, step).to_bytes(8, "big")
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F  # 动态截断（RFC 4226 §5.3）
    binary = (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF)
    return str(binary % (10 ** digits)).zfill(digits)


def totp_verify(secret: str, code: str, window: int = _TOTP_WINDOW,
                ts: float = None) -> bool:
    """校验动态码；允许 ±window 个步长的时钟漂移。恒定时间比较防时序侧信道。"""
    c = (code or "").strip().replace(" ", "")
    if not secret or not c.isdigit():
        return False
    t = time.time() if ts is None else float(ts)
    for delta in range(-abs(int(window)), abs(int(window)) + 1):
        expect = totp_code(secret, t + delta * _TOTP_STEP)
        if expect and hmac.compare_digest(expect, c):
            return True
    return False


def totp_uri(secret: str, account: str, issuer: str = _TOTP_ISSUER) -> str:
    """生成 otpauth:// URI，供认证器 App 扫码/手动录入。

    不生成二维码图片：二维码需要额外依赖（qrcode/PIL），而这类依赖在 32 位精简
    运行时会缺。URI 本身 + 手动输入密钥已能满足现场（App 都支持手动录入）。
    """
    from urllib.parse import quote
    label = quote("%s:%s" % (issuer, account or "user"), safe="")
    return ("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d"
            % (label, secret, quote(issuer, safe=""), _TOTP_DIGITS, _TOTP_STEP))


def _totp_get(username: str):
    """读某用户的 TOTP 记录 → (secret, enabled, last_step)；无记录返回 (None, False, 0)。"""
    if not _db_ready():
        return None, False, 0
    try:
        with storage._db_conn() as c:
            row = c.execute("SELECT secret, enabled, last_step FROM user_totp WHERE username = ?",
                            (username,)).fetchone()
        if not row:
            return None, False, 0
        return row[0], bool(row[1]), int(row[2] or 0)
    except Exception as e:
        logging.warning("读取 TOTP 记录失败（%s）: %s", username, e)
        return None, False, 0


def _totp_put(username: str, secret, enabled=None, last_step=None):
    """写入/更新某用户的 TOTP 记录（secret=None 表示删除记录）。"""
    if not _db_ready():
        return False
    try:
        with storage._db_conn() as c:
            if secret is None:
                c.execute("DELETE FROM user_totp WHERE username = ?", (username,))
                return True
            old_secret, old_enabled, old_step = _totp_get(username)
            en = int(bool(old_enabled if enabled is None else enabled))
            st = old_step if last_step is None else int(last_step)
            if old_secret is None:
                c.execute("INSERT INTO user_totp (username, secret, enabled, created_at, last_step) "
                          "VALUES (?, ?, ?, ?, ?)", (username, secret, en, time.time(), st))
            else:
                c.execute("UPDATE user_totp SET secret = ?, enabled = ?, last_step = ? "
                          "WHERE username = ?", (secret, en, st, username))
            return True
    except Exception as e:
        logging.warning("写入 TOTP 记录失败（%s）: %s", username, e)
        return False


def totp_status(username: str) -> dict:
    """某用户的 TOTP 状态（不含密钥本身 —— 密钥绝不出库）。"""
    secret, enabled, _ = _totp_get(username)
    return {"username": username, "enabled": bool(enabled and secret),
            "has_secret": bool(secret), "issuer": _TOTP_ISSUER,
            "digits": _TOTP_DIGITS, "period": _TOTP_STEP}


def totp_begin_setup(username: str) -> dict:
    """开始绑定：生成新密钥并写入（enabled 仍为 0，需用一次验证码确认）。

    为什么必须"先用一次码确认"：若只生成就置为启用，用户可能压根没扫上码，
    下次登录就自己把自己锁在门外。
    """
    if not _db_ready():
        return {"ok": False, "message": "数据库不可用"}
    secret = totp_generate_secret()
    if not _totp_put(username, secret, enabled=False, last_step=0):
        return {"ok": False, "message": "写入密钥失败"}
    return {"ok": True, "secret": secret, "uri": totp_uri(secret, username),
            "message": "请用认证器 App 扫描/录入，然后输入一次动态码完成绑定"}


def totp_confirm(username: str, code: str) -> dict:
    """用一次动态码确认绑定，确认成功后启用 TOTP。"""
    secret, _enabled, _step = _totp_get(username)
    if not secret:
        return {"ok": False, "message": "尚未开始绑定，请先生成密钥"}
    if not totp_verify(secret, code):
        return {"ok": False, "message": "动态码不正确（请确认手机时间已自动同步）"}
    _totp_put(username, secret, enabled=True, last_step=totp_step())
    logging.info("用户 %s 已启用双因素认证（TOTP）", username)
    return {"ok": True, "message": "双因素认证已启用"}


def totp_disable(username: str) -> dict:
    """关闭双因素认证并删除密钥。"""
    secret, _enabled, _step = _totp_get(username)
    if not secret:
        return {"ok": False, "message": "该账号未启用双因素认证"}
    _totp_put(username, None)
    logging.warning("用户 %s 已关闭双因素认证（TOTP）", username)
    return {"ok": True, "message": "双因素认证已关闭"}


def totp_required(username: str) -> bool:
    """该用户登录时是否必须提供动态码。"""
    secret, enabled, _ = _totp_get(username)
    return bool(secret and enabled)


def totp_check(username: str, code: str) -> bool:
    """登录时的动态码校验（含防重放：同一窗口内的码只能成功一次）。"""
    secret, enabled, last_step = _totp_get(username)
    if not secret or not enabled:
        return True  # 未启用则视为通过（调用方应先用 totp_required 判断）
    if not totp_verify(secret, code):
        return False
    cur = totp_step()
    if cur <= last_step:
        logging.warning("检测到 TOTP 动态码重放尝试（用户 %s，步号 %d）", username, cur)
        return False
    _totp_put(username, secret, enabled=True, last_step=cur)
    return True


# ======================================================================
# HTTPS 证书管理（P2-12，v1.2.15 新增）
#
# ■ 为什么要有
#     面板能改授时配置、能下发客户端、能重启服务。用自签证书时现场最常见的两个
#     事故是：① 证书过期了没人知道，浏览器突然报错、运维以为服务坏了；② 证书与
#     私钥不匹配（换了一个忘了另一个），服务启动失败且日志只有一句 SSL 错误。
#     本段提供"看有效期 / 校验配对比对 / 上传替换 / 尽力自动生成"四件事。
#
# ■ 生成能力的诚实边界
#     自动生成需要 `cryptography` 库。打包后的 32 位精简运行时**不一定带**这个库，
#     因此生成接口在缺依赖时会明确报错并提示改用上传 —— 不做半吊子的假成功。
# ======================================================================

def _cert_targets():
    """返回（证书路径, 私钥路径）的绝对路径（与 TLS 配置一致，相对路径按 BASE_DIR 解析）。"""
    cert = ns.cfg.get("http_tls_cert", "") or ""
    key = ns.cfg.get("http_tls_key", "") or ""
    out = []
    for p in (cert, key):
        if p and not os.path.isabs(p):
            p = os.path.join(ns.BASE_DIR, p)
        out.append(p)
    return out[0], out[1]


def _decode_cert_file(path: str) -> dict:
    """解析证书文件的主题/签发者/有效期。

    用 CPython 自带的 `ssl._ssl._test_decode_cert`（不需要额外依赖）。它是私有 API，
    但多年稳定；失败时降级为"只报能读到文件"而不抛异常。
    """
    info = {"path": path, "exists": bool(path and os.path.isfile(path))}
    if not info["exists"]:
        return info
    try:
        info["size"] = os.path.getsize(path)
    except OSError:
        pass
    try:
        import ssl as _ssl
        d = _ssl._ssl._test_decode_cert(path)
        info["subject"] = {k: v for k, v in d.get("subject", ((("", ""),),))[0]} if d.get("subject") else {}
        info["issuer"] = {k: v for k, v in d.get("issuer", ((("", ""),),))[0]} if d.get("issuer") else {}
        info["notBefore"] = d.get("notBefore", "")
        info["notAfter"] = d.get("notAfter", "")
        info["serialNumber"] = d.get("serialNumber", "")
        info["subjectAltName"] = d.get("subjectAltName", ())
        info["parsed"] = True
        # 到期天数（用 UTC 解析，避免时区把"还有 1 天"算成"已过期"）
        na = d.get("notAfter", "")
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
            try:
                dt = datetime.strptime(na.replace("GMT", "UTC").strip(), fmt).replace(tzinfo=timezone.utc)
                info["days_left"] = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
                break
            except ValueError:
                continue
    except Exception as e:
        info["parsed"] = False
        info["error"] = str(e)
    return info


def _cert_key_pair_ok(cert_pem: bytes, key_pem: bytes) -> str:
    """校验证书与私钥是否配套；配套返回空串，否则返回错误信息。

    做法：把两者写到临时目录，交给 `ssl.SSLContext.load_cert_chain` 判定 ——
    这是 OpenSSL 自己的判定，比手工比对公钥更可靠（兼容 RSA/ECC/链式证书）。
    """
    import ssl as _ssl
    import tempfile
    d = tempfile.mkdtemp(prefix="ntp_certchk_")
    cp = os.path.join(d, "cert.pem")
    kp = os.path.join(d, "key.pem")
    try:
        with open(cp, "wb") as f:
            f.write(cert_pem)
        with open(kp, "wb") as f:
            f.write(key_pem)
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cp, keyfile=kp)
        return ""
    except Exception as e:
        return "证书与私钥不匹配或格式非法：%s" % e
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def cert_info() -> dict:
    """证书概况（面板「HTTPS」区展示：有效期、剩余天数、是否自签）。"""
    cert_path, key_path = _cert_targets()
    cinfo = _decode_cert_file(cert_path)
    kinfo = {"path": key_path, "exists": bool(key_path and os.path.isfile(key_path))}
    if kinfo["exists"]:
        try:
            kinfo["size"] = os.path.getsize(key_path)
        except OSError:
            pass
    subj = (cinfo.get("subject") or {}).get("commonName", "")
    iss = (cinfo.get("issuer") or {}).get("commonName", "")
    return {"tls_enabled": bool(ns.cfg.get("http_tls_enabled", False)),
            # 实际生效的协议与回落原因：tls_enabled 只是"用户想要"，tls_actual 才是
            # "现场真正跑的"。两者不一致时必须让面板看得见（历史上这里只回想要值，
            # 导致证书失败回落 HTTP 后用户仍以为在用 HTTPS）。
            "tls_actual": panel_scheme(),
            "tls_fallback_reason": tls_fallback_reason(),
            "cert": cinfo, "key": kinfo,
            "common_name": subj, "issuer": iss,
            "self_signed": bool(subj and subj == iss),
            "days_left": cinfo.get("days_left"),
            "expiring_soon": bool(cinfo.get("days_left") is not None and cinfo["days_left"] <= 30),
            "generate_available": _cert_generate_available()}


def _cert_generate_available() -> bool:
    """本机能否自动生成自签证书（依赖可选的 cryptography 库）。"""
    try:
        import cryptography  # noqa: F401
        return True
    except Exception:
        return False


def api_cert_upload(cert_pem: bytes, key_pem: bytes, client_ip: str = "-") -> dict:
    """上传并替换面板 HTTPS 的证书与私钥（替换前自动备份旧文件）。

    只有当"证书与私钥配套"校验通过才落盘 —— 否则服务下次启动会因为加载证书失败
    而起不来（面板全黑，只能到机房里去救）。
    """
    if not cert_pem or not key_pem:
        return {"ok": False, "message": "证书与私钥都必须提供"}
    err = _cert_key_pair_ok(cert_pem, key_pem)
    if err:
        return {"ok": False, "message": err}
    cert_path, key_path = _cert_targets()
    if not cert_path or not key_path:
        return {"ok": False, "message": "尚未配置 tls_cert / tls_key 路径，请先在配置中填写"}
    backup = {}
    try:
        for p, blob in ((cert_path, cert_pem), (key_path, key_pem)):
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            if os.path.exists(p):
                bkp = p + ".bak_%s" % util_time.fmt_stamp()
                try:
                    with open(p, "rb") as f:
                        old = f.read()
                    with open(bkp, "wb") as f:
                        f.write(old)
                    backup[os.path.basename(p)] = bkp
                except OSError as e:
                    logging.warning("备份旧证书失败（继续替换）: %s", e)
            with open(p, "wb") as f:
                f.write(blob)
            if p == key_path:  # L3：私钥落盘后收紧 ACL
                _harden_private_key_acl(p)
    except Exception as e:
        return {"ok": False, "message": "写入证书失败: %s" % e}
    ns.audit_log("上传 HTTPS 证书", "证书与私钥已替换（需重启面板生效）", client_ip)
    return {"ok": True, "message": "证书已替换，需重启面板后生效",
            "backup": backup, "info": cert_info()}


def api_cert_generate(common_name: str = "", days: int = 825,
                      client_ip: str = "-") -> dict:
    """生成自签证书并写入配置的路径（需要可选的 cryptography 库）。

    Args:
        common_name: 证书 CN；留空取本机主机名
        days: 有效期天数（默认 825 —— 主流浏览器对自签证书的最长信任期）
    """
    if not _cert_generate_available():
        return {"ok": False,
                "message": "本机未安装 cryptography 库，无法自动生成。"
                           "请用 openssl 或 PowerShell 生成后通过「上传证书」导入。"}
    cert_path, key_path = _cert_targets()
    if not cert_path or not key_path:
        return {"ok": False, "message": "尚未配置 tls_cert / tls_key 路径"}
    cn = (common_name or "").strip()
    if not cn:
        try:
            cn = socket.gethostname()
        except Exception:
            cn = "win-ntp-server"
    try:
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.now(timezone.utc)
        # SAN 必须带上 CN 本身 + 本机地址：现代浏览器已不看 CN，只看 SAN，
        # 漏掉 SAN 会让面板一直报"证书不受信任"（现场最常见的自签证书坑）。
        alt = []
        try:
            alt.append(x509.DNSName(cn))
        except ValueError:
            pass
        for addr in ("127.0.0.1", "::1"):
            try:
                alt.append(x509.IPAddress(ipaddress.ip_address(addr)))
            except ValueError:
                pass
        try:
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                try:
                    alt.append(x509.IPAddress(ipaddress.ip_address(ip)))
                except ValueError:
                    pass
        except Exception:
            pass
        cert = (x509.CertificateBuilder()
                .subject_name(subject).issuer_name(subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=max(1, int(days))))
                .add_extension(x509.SubjectAlternativeName(alt), critical=False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption())
    except Exception as e:
        return {"ok": False, "message": "生成证书失败: %s" % e}
    res = api_cert_upload(cert_pem, key_pem, client_ip)
    if res.get("ok"):
        ns.audit_log("生成自签证书", "CN=%s，有效期 %d 天" % (cn, int(days)), client_ip)
        res["message"] = "自签证书已生成（CN=%s），需重启面板后生效" % cn
    return res


# ======================================================================
# 单点登录（OIDC / OAuth2 授权码流程 + PKCE，Web 管理面板）
# ----------------------------------------------------------------------
# 用途：面板登录页增加「使用 XXX 登录」入口，跳转到统一认证平台完成认证，
#       回跳后用 ID Token 建立与本地登录同等的面板会话。
# 安全要点：
#   · state 一次性且绑定浏览器 Cookie（防登录 CSRF）；nonce 防 ID Token 重放；
#   · 强制 PKCE(S256)，兼容公开客户端与机密客户端；
#   · ID Token 必须验签（RS/PS/ES/HS 系列），并校验 iss / aud / exp / nbf / nonce；
#   · 不在本模块保存任何明文口令；SSO 自动建号的账号不设可用本地口令；
#   · 保留本地账号密码登录与内置管理员/超级管理员恢复通道（不被 SSO 接管）。
# 配置见 ns.cfg 的 sso_* 键（[auth] 段），默认关闭。
# ======================================================================

_SSO_PENDING_TTL = 600          # 登录请求（state）有效期（秒）
_SSO_META_TTL = 3600            # OIDC 发现文档缓存时长（秒）
_SSO_JWKS_TTL = 3600            # JWKS 公钥集缓存时长（秒）
_SSO_HTTP_MAX_BYTES = 1024 * 1024  # 外部 HTTP 响应体上限，防异常大包

_sso_pending = {}               # state -> {nonce, verifier, redirect_uri, expires}
_sso_pending_lock = threading.Lock()
_sso_meta_cache = {}            # 配置键 -> (过期时间, 发现结果)
_sso_meta_lock = threading.Lock()
_sso_jwks_cache = {}            # jwks_uri -> (过期时间, keys)
_sso_jwks_lock = threading.Lock()


def _b64url_encode(data: bytes) -> str:
    """JWT 使用的 base64url 编码（无填充）。"""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    """JWT 使用的 base64url 解码（容忍缺失填充）。"""
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sso_enabled() -> bool:
    """单点登录是否已开启且必填项齐全（缺少 issuer / client_id 时视为未启用）。"""
    if not ns.cfg.get("sso_enabled", False):
        return False
    return bool(str(ns.cfg.get("sso_issuer", "") or "").strip()
                and str(ns.cfg.get("sso_client_id", "") or "").strip())


def sso_display_name() -> str:
    """登录页单点登录按钮显示的名称。"""
    return str(ns.cfg.get("sso_display_name", "") or "统一身份认证").strip() or "统一身份认证"


def sso_login_block() -> str:
    """登录页单点登录入口 HTML（未启用时返回空串，页面不显示任何变化）。"""
    if not sso_enabled():
        return ""
    name = html.escape(sso_display_name())
    return ('<div class="sso-block"><a class="btn sso-btn" href="/auth/sso/login">'
            '使用%s登录</a><div class="sso-sep"><span>或使用本地账号密码</span></div></div>' % name)


def _sso_http_json(url, method="GET", data=None, headers=None, timeout=8.0):
    """向 OIDC 端点发请求并解析 JSON（限制响应体大小，HTTP 错误交由调用方处理）。"""
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(_SSO_HTTP_MAX_BYTES + 1)
    if len(raw) > _SSO_HTTP_MAX_BYTES:
        raise ValueError("OIDC 端点响应体过大")
    return json.loads(raw.decode("utf-8"))


def _sso_discover(force=False):
    """获取 OIDC 端点信息：优先从 issuer 的 .well-known 发现，其次用显式覆盖配置。"""
    issuer = str(ns.cfg.get("sso_issuer", "") or "").strip().rstrip("/")
    if not issuer:
        raise ValueError("未配置单点登录 Issuer")
    overrides = {
        "authorization_endpoint": str(ns.cfg.get("sso_authorization_endpoint", "") or "").strip(),
        "token_endpoint": str(ns.cfg.get("sso_token_endpoint", "") or "").strip(),
        "jwks_uri": str(ns.cfg.get("sso_jwks_uri", "") or "").strip(),
    }
    cache_key = issuer + "|" + "|".join(overrides.values())
    now = time.time()
    with _sso_meta_lock:
        ent = _sso_meta_cache.get(cache_key)
        if ent and not force and ent[0] > now:
            return dict(ent[1])

    meta = {}
    need_discovery = not all(overrides.values())
    if need_discovery:
        try:
            doc = _sso_http_json(issuer + "/.well-known/openid-configuration",
                                 headers={"Accept": "application/json"}, timeout=8.0)
        except urllib.error.HTTPError as e:
            raise ValueError("获取 OIDC 发现文档失败（HTTP %s）" % e.code)
        except Exception as e:
            raise ValueError("获取 OIDC 发现文档失败：%s" % e)
        if not isinstance(doc, dict):
            raise ValueError("OIDC 发现文档格式错误")
        doc_iss = str(doc.get("issuer", "") or "").rstrip("/")
        if doc_iss and doc_iss != issuer:
            raise ValueError("OIDC 发现文档的 issuer 与配置不一致")
        meta.update(doc)
    for k, v in overrides.items():
        if v:
            meta[k] = v
    meta["issuer"] = issuer
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not str(meta.get(k, "") or "").strip():
            raise ValueError("OIDC 配置缺少 %s（请检查 Issuer 或显式填写端点）" % k)
    with _sso_meta_lock:
        _sso_meta_cache[cache_key] = (now + _SSO_META_TTL, dict(meta))
    return meta


def sso_start_login(redirect_uri: str):
    """发起单点登录：生成 state/nonce/PKCE 并返回 (授权跳转地址, state, 错误信息)。"""
    if not sso_enabled():
        return None, "", "单点登录未启用或配置不完整"
    try:
        meta = _sso_discover()
    except Exception as e:
        logging.warning("单点登录配置检查失败: %s", e)
        return None, "", "单点登录配置错误：%s" % e

    verifier = secrets.token_urlsafe(48)
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    now = time.time()
    with _sso_pending_lock:
        for st in [k for k, v in _sso_pending.items() if v.get("expires", 0) <= now]:
            _sso_pending.pop(st, None)
        if len(_sso_pending) >= 500:  # 防异常刷接口导致内存堆积：丢弃最旧的一批
            old = sorted(_sso_pending.items(), key=lambda kv: kv[1].get("expires", 0))[:100]
            for st, _v in old:
                _sso_pending.pop(st, None)
        _sso_pending[state] = {"nonce": nonce, "verifier": verifier,
                               "redirect_uri": redirect_uri, "expires": now + _SSO_PENDING_TTL}

    scopes = str(ns.cfg.get("sso_scopes", "") or "openid profile email").split()
    if "openid" not in scopes:
        scopes.insert(0, "openid")
    params = {
        "response_type": "code",
        "client_id": str(ns.cfg.get("sso_client_id", "") or "").strip(),
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    auth_url = meta["authorization_endpoint"]
    sep = "&" if "?" in auth_url else "?"
    return auth_url + sep + urllib.parse.urlencode(params), state, ""


def _sso_exchange_code(meta, code, pend):
    """用授权码向令牌端点换取令牌（支持 client_secret_basic / post 与纯 PKCE）。"""
    token_url = meta.get("token_endpoint")
    if not token_url:
        raise ValueError("OIDC 配置缺少令牌端点")
    client_id = str(ns.cfg.get("sso_client_id", "") or "").strip()
    secret = str(ns.cfg.get("sso_client_secret", "") or "")
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": pend["redirect_uri"],
        "client_id": client_id,
        "code_verifier": pend["verifier"],
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Accept": "application/json"}
    if secret:
        methods = meta.get("token_endpoint_auth_methods_supported") or []
        has_basic = isinstance(methods, list) and "client_secret_basic" in methods
        has_post = isinstance(methods, list) and "client_secret_post" in methods
        if has_post and not has_basic:
            form["client_secret"] = secret
        else:
            raw = (client_id + ":" + secret).encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    body = urllib.parse.urlencode(form).encode("utf-8")
    try:
        data = _sso_http_json(token_url, method="POST", data=body, headers=headers, timeout=10.0)
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read(512).decode("utf-8", "ignore")
        except Exception:
            detail = ""
        raise ValueError("换取令牌失败（HTTP %s）%s" % (e.code, ("：" + detail[:120]) if detail else ""))
    except Exception as e:
        raise ValueError("换取令牌失败：%s" % e)
    if not isinstance(data, dict):
        raise ValueError("令牌端点响应格式错误")
    if data.get("error"):
        raise ValueError("令牌端点返回错误：%s" % str(data.get("error_description") or data.get("error"))[:160])
    return data


def _sso_jwks(jwks_uri: str, force: bool = False):
    """获取并缓存 JWKS 公钥集（含简单过期缓存；未知 kid 时由调用方 force 刷新一次）。"""
    now = time.time()
    with _sso_jwks_lock:
        ent = _sso_jwks_cache.get(jwks_uri)
        if ent and not force and ent[0] > now:
            return ent[1]
    try:
        doc = _sso_http_json(jwks_uri, headers={"Accept": "application/json"}, timeout=8.0)
    except Exception as e:
        raise ValueError("获取 JWKS 公钥集失败：%s" % e)
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS 公钥集为空或格式错误")
    with _sso_jwks_lock:
        _sso_jwks_cache[jwks_uri] = (now + _SSO_JWKS_TTL, keys)
    return keys


def _sso_verify_signature(alg: str, kid, signature: bytes, signing_input: bytes):
    """校验 JWT 签名（HS256/384/512、RS256/384/512、PS256/384/512、ES256/384/512）。"""
    if alg.startswith("HS"):
        digestmod = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                     "HS512": hashlib.sha512}.get(alg)
        if digestmod is None:
            raise ValueError("不支持的签名算法：%s" % alg)
        secret = str(ns.cfg.get("sso_client_secret", "") or "").encode("utf-8")
        if not secret:
            raise ValueError("未配置客户端密钥，无法校验 HS 签名")
        expect = hmac.new(secret, signing_input, digestmod).digest()
        if not hmac.compare_digest(expect, signature):
            raise ValueError("ID Token 签名校验失败")
        return

    meta = _sso_discover()
    jwks_uri = meta.get("jwks_uri")
    if not jwks_uri:
        raise ValueError("OIDC 配置缺少公钥集地址")
    keys = _sso_jwks(jwks_uri)

    def _pick(keyset):
        for k in keyset:
            if not isinstance(k, dict):
                continue
            if k.get("use") and k.get("use") != "sig":
                continue
            if kid and str(k.get("kid", "")) != str(kid):
                continue
            return k
        return None

    jwk = _pick(keys)
    if jwk is None and kid:
        jwk = _pick(_sso_jwks(jwks_uri, force=True))
    if jwk is None:
        raise ValueError("未找到匹配的 ID Token 签名公钥")

    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.asymmetric import utils as asym_utils
    except Exception as e:
        raise ValueError("缺少 cryptography 库，无法校验 ID Token 签名：%s" % e)

    hash_alg = {"256": hashes.SHA256(), "384": hashes.SHA384(),
                "512": hashes.SHA512()}.get(alg[-3:])
    if hash_alg is None or alg[:2] not in ("RS", "PS", "ES"):
        raise ValueError("不支持的签名算法：%s" % alg)
    kty = str(jwk.get("kty", "") or "")
    try:
        if alg[:2] in ("RS", "PS"):
            if kty != "RSA":
                raise ValueError("ID Token 公钥类型与算法不匹配")
            n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
            e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
            pub = rsa.RSAPublicNumbers(e, n).public_key()
            if alg[:2] == "PS":
                pad = padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=hash_alg.digest_size)
                pub.verify(signature, signing_input, pad, hash_alg)
            else:
                pub.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
        else:
            if kty != "EC":
                raise ValueError("ID Token 公钥类型与算法不匹配")
            crv = str(jwk.get("crv", "") or "")
            curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(),
                     "P-521": ec.SECP521R1()}.get(crv)
            if curve is None:
                raise ValueError("不支持的椭圆曲线：%s" % crv)
            x = int.from_bytes(_b64url_decode(str(jwk["x"])), "big")
            y = int.from_bytes(_b64url_decode(str(jwk["y"])), "big")
            pub = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
            if len(signature) % 2 != 0:
                raise ValueError("ECDSA 签名格式错误")
            half = len(signature) // 2
            r = int.from_bytes(signature[:half], "big")
            s = int.from_bytes(signature[half:], "big")
            der = asym_utils.encode_dss_signature(r, s)
            pub.verify(der, signing_input, ec.ECDSA(hash_alg))
    except InvalidSignature:
        raise ValueError("ID Token 签名校验失败")
    except ValueError:
        raise
    except Exception as e:
        raise ValueError("ID Token 签名校验失败：%s" % e)


def _sso_verify_id_token(id_token: str, nonce: str):
    """解析并校验 ID Token（签名 + iss/aud/exp/nbf/nonce/sub），返回声明字典。"""
    try:
        parts = str(id_token or "").split(".")
        if len(parts) != 3:
            raise ValueError("不是三段式 JWT")
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        signature = _b64url_decode(parts[2])
    except Exception:
        raise ValueError("ID Token 解析失败")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("ID Token 结构错误")
    alg = str(header.get("alg", "") or "").upper()
    if not alg or alg == "NONE":
        raise ValueError("ID Token 未签名（alg=none 不被接受）")
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    _sso_verify_signature(alg, header.get("kid"), signature, signing_input)

    expect_iss = str(ns.cfg.get("sso_issuer", "") or "").strip().rstrip("/")
    got_iss = str(claims.get("iss", "") or "").rstrip("/")
    if not got_iss or got_iss != expect_iss:
        raise ValueError("ID Token 签发者（iss）与配置不一致")
    client_id = str(ns.cfg.get("sso_client_id", "") or "").strip()
    aud = claims.get("aud")
    if isinstance(aud, list):
        aud_ok = client_id in [str(a) for a in aud]
    else:
        aud_ok = isinstance(aud, str) and aud == client_id
    if not aud_ok:
        raise ValueError("ID Token 受众（aud）与客户端 ID 不匹配")
    azp = claims.get("azp")
    if azp is not None and str(azp) != client_id:
        raise ValueError("ID Token 授权方（azp）与客户端 ID 不匹配")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or time.time() > float(exp) + 60:
        raise ValueError("ID Token 已过期")
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and time.time() + 60 < float(nbf):
        raise ValueError("ID Token 尚未生效")
    got_nonce = str(claims.get("nonce", "") or "")
    if not nonce or not hmac.compare_digest(got_nonce.encode("utf-8"), nonce.encode("utf-8")):
        raise ValueError("ID Token nonce 校验失败")
    if not str(claims.get("sub", "") or "").strip():
        raise ValueError("ID Token 缺少用户标识（sub）")
    return claims


def _sso_userinfo_merge(meta, token_data, claims):
    """可选地调用 userinfo 端点补充 ID Token 中缺失的声明（失败不阻断登录）。"""
    url = str(meta.get("userinfo_endpoint", "") or "").strip()
    access = str(token_data.get("access_token", "") or "")
    if not url or not access:
        return claims
    try:
        info = _sso_http_json(url, headers={"Authorization": "Bearer " + access,
                                            "Accept": "application/json"}, timeout=6.0)
        if not isinstance(info, dict):
            return claims
        if str(info.get("sub", "") or "") != str(claims.get("sub", "") or ""):
            return claims
        out = dict(claims)
        for k, v in info.items():
            if v not in (None, "") and out.get(k) in (None, ""):
                out[k] = v
        return out
    except Exception as e:
        logging.debug("单点登录 userinfo 获取失败（忽略，继续用 ID Token 声明）: %s", e)
        return claims


def _sso_sanitize_username(raw: str) -> str:
    """把 IdP 声明值规范成面板合法的用户名（3~32 位字母/数字/下划线/中划线）。"""
    s = re.sub(r"[^A-Za-z0-9_-]", "_", str(raw or "").strip())
    if not re.search(r"[A-Za-z0-9]", s):
        return ""
    if len(s) > 32:
        s = s[:20] + "_" + hashlib.sha256(s.encode("utf-8")).hexdigest()[:10]
    return s if len(s) >= 3 else ""


def _sso_username_from_claims(claims: dict) -> str:
    """按配置的声明字段（及常见回退字段）提取面板用户名；无法提取时用 sub 摘要兜底。"""
    issuer = str(ns.cfg.get("sso_issuer", "") or "").strip().rstrip("/")
    configured = str(ns.cfg.get("sso_username_claim", "") or "preferred_username").strip() or "preferred_username"
    seen = set()
    for key in (configured, "preferred_username", "email", "name", "sub"):
        if key in seen:
            continue
        seen.add(key)
        val = claims.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        name = _sso_sanitize_username(val)
        if name:
            return name
    sub = str(claims.get("sub", "") or "").strip()
    if sub:
        return "sso_" + hashlib.sha256((issuer + "|" + sub).encode("utf-8")).hexdigest()[:12]
    return ""


def resolve_sso_user(claims: dict):
    """把已认证的 OIDC 声明映射为面板用户与角色，返回 (username, role, 错误信息)。

    规则：
      · 已存在的面板账号：沿用其角色；停用则拒绝；
      · 不存在的账号：sso_auto_create=true 时按 sso_default_role 自动建号；
      · 内置管理员账号名与超级管理员保留名不允许被 SSO 占用（防提权/防覆盖恢复通道）。
    """
    username = _sso_username_from_claims(claims)
    if not username:
        return None, None, "无法从身份令牌确定面板用户名"
    if _is_super_admin(username):
        return None, None, "单点登录不允许使用系统保留账号"
    user = get_user(username)
    if user is not None:
        if not user["enabled"]:
            return None, None, "面板账号已停用：%s" % username
        _touch_last_login(username)
        return username, user["role"], ""
    builtin_user = str(ns.cfg.get("admin_user", "admin") or "admin").strip()
    if username == builtin_user:
        return None, None, "单点登录不允许占用内置管理员账号：%s" % builtin_user
    if not bool(ns.cfg.get("sso_auto_create", True)):
        return None, None, "单点登录账号未授权（面板中不存在同名用户：%s）" % username
    if not _db_ready():
        return None, None, "数据库未就绪，无法创建单点登录账号"
    role = str(ns.cfg.get("sso_default_role", "viewer") or "viewer").strip().lower()
    if role not in ns.ROLE_RANK:
        role = ns.ROLE_VIEWER
    now = time.time()
    try:
        with storage._db_lock:
            storage._db.execute(
                "INSERT INTO users (username, password_hash, role, enabled, created_at, last_login) "
                "VALUES (?, ?, ?, 1, ?, ?)", (username, "", role, now, now))
            storage._db.commit()
    except sqlite3.IntegrityError:
        u2 = get_user(username)
        if u2 is not None and u2["enabled"]:
            _touch_last_login(username)
            return username, u2["role"], ""
        return None, None, "创建单点登录账号失败"
    except sqlite3.Error as e:
        logging.error("创建单点登录账号失败: %s", e)
        return None, None, "写入数据库失败"
    logging.info("单点登录自动创建面板账号: %s（角色 %s）", username, role)
    return username, role, ""


def sso_handle_callback(code: str, state: str, state_cookie: str,
                        error: str = "", error_description: str = "") -> dict:
    """处理 OIDC 回调：校验 state → 换取令牌 → 验 ID Token → 映射用户。

    成功返回 {"ok": True, "username", "role", "sub"}；失败返回 {"ok": False, "error"}。
    不直接创建会话（由 Web 层统一写 Cookie 与审计）。
    """
    if error:
        msg = str(error_description or error).strip()[:200]
        return {"ok": False, "error": "统一认证平台返回错误：%s" % msg}
    if not sso_enabled():
        return {"ok": False, "error": "单点登录未启用"}
    state = str(state or "")
    code = str(code or "")
    if not state or not code:
        return {"ok": False, "error": "单点登录回调缺少必要参数"}
    if not state_cookie or not hmac.compare_digest(str(state_cookie).encode("utf-8"), state.encode("utf-8")):
        return {"ok": False, "error": "登录状态校验失败，请从登录页重新发起"}
    now = time.time()
    with _sso_pending_lock:
        pend = _sso_pending.pop(state, None)
        expired = [k for k, v in _sso_pending.items() if v.get("expires", 0) <= now]
        for k in expired:
            _sso_pending.pop(k, None)
    if not pend or pend.get("expires", 0) < now:
        return {"ok": False, "error": "登录请求已过期或已使用，请重新发起"}
    try:
        meta = _sso_discover()
        token_data = _sso_exchange_code(meta, code, pend)
        id_token = str(token_data.get("id_token", "") or "")
        if not id_token:
            raise ValueError("令牌响应缺少 id_token（请确认 scope 包含 openid）")
        claims = _sso_verify_id_token(id_token, pend["nonce"])
        claims = _sso_userinfo_merge(meta, token_data, claims)
        username, role, msg = resolve_sso_user(claims)
        if not username:
            return {"ok": False, "error": msg}
        return {"ok": True, "username": username, "role": role,
                "sub": str(claims.get("sub", "") or "")}
    except Exception as e:
        logging.warning("单点登录回调处理失败: %s", e)
        return {"ok": False, "error": "单点登录失败：%s" % str(e)[:200]}
