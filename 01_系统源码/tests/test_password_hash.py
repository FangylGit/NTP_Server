# -*- coding: utf-8 -*-
"""口令哈希（PBKDF2-HMAC-SHA256）单元测试。

覆盖要点：
- 往返验证：哈希后能验证通过、错误口令被拒；
- 盐随机性：同一口令两次哈希结果必须不同（否则等于无盐，彩虹表可命中）；
- 畸形输入：各种坏格式存储串安全失败，不得抛异常把面板打挂；
- 配置形态识别：明文 / PBKDF2 串 / 旧 SHA-256 摘要三种形态都必须能登录；
- 强制改密判定：明文默认口令要改，摘要形态不要求改；
- 超管凭据：必须是 PBKDF2 且对错误口令拒绝（不依赖明文，任何机器可跑）。
"""
import hashlib  # 导入 hashlib 以便构造历史遗留的 SHA-256 摘要做兼容性验证

import ntp_server as ns  # 导入被测模块
import config  # 配置加载域：load_config 的真正所有者（P3 拆分后）
import webauth  # 域模块：符号已从主模块搬到这里


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    webauth._sessions = {}  # 清空会话
    webauth._password_hash = ""  # 清空口令哈希


# ---------- 基础：哈希与验证 ----------

def test_pbkdf2_roundtrip():
    """同一口令应能通过自身生成的存储串验证。"""
    stored = webauth.pbkdf2_hash("MySecret123")
    assert webauth.pbkdf2_verify("MySecret123", stored) is True


def test_pbkdf2_wrong_password_rejected():
    """错误口令必须被拒绝。"""
    stored = webauth.pbkdf2_hash("MySecret123")
    assert webauth.pbkdf2_verify("MySecret124", stored) is False
    assert webauth.pbkdf2_verify("", stored) is False
    assert webauth.pbkdf2_verify("MySecret123 ", stored) is False  # 不做隐式 trim，归一化由上层负责


def test_pbkdf2_salt_is_random():
    """核心安全属性：同一口令两次哈希必须不同 —— 这正是无盐 SHA-256 的缺陷所在。"""
    a = webauth.pbkdf2_hash("SamePassword")
    b = webauth.pbkdf2_hash("SamePassword")
    assert a != b  # 盐不同 → 存储串不同
    assert webauth.pbkdf2_verify("SamePassword", a) is True  # 但两者都能验证同一口令
    assert webauth.pbkdf2_verify("SamePassword", b) is True


def test_pbkdf2_stored_format_is_self_describing():
    """存储串必须自带算法与迭代次数，便于将来再次迁移（如换 Argon2）。"""
    parts = webauth.pbkdf2_hash("X").split("$")
    assert len(parts) == 5
    assert parts[0] == "pbkdf2"
    assert parts[1] == "sha256"
    assert int(parts[2]) == webauth._PBKDF2_ITERATIONS
    assert len(bytes.fromhex(parts[3])) == 16  # 128 位盐
    assert len(bytes.fromhex(parts[4])) == 32  # SHA-256 输出 32 字节


def test_pbkdf2_is_not_plain_sha256():
    """回归防线：存储串绝不能退化成无盐 SHA-256。"""
    stored = webauth.pbkdf2_hash("SomePassword")
    legacy = hashlib.sha256(b"SomePassword").hexdigest()
    assert stored != legacy  # 不是裸摘要
    assert legacy not in stored  # 内部也不含旧式摘要


def test_pbkdf2_verify_malformed_returns_false():
    """畸形存储串必须安全失败，而不是抛异常 —— 一条写坏的配置不该让面板无法登录。"""
    for bad in ["", None, "garbage", "pbkdf2$sha256$abc$x$y", "pbkdf2$sha256$0$00$00",
                "pbkdf2$md5$1000$00$00", "pbkdf2$a$b$c", "plaintext"]:
        assert webauth.pbkdf2_verify("pw", bad) is False, bad


def test_is_pbkdf2_hash():
    """形态识别函数。"""
    assert webauth.is_pbkdf2_hash(webauth.pbkdf2_hash("p")) is True
    assert webauth.is_pbkdf2_hash("plaintext") is False
    assert webauth.is_pbkdf2_hash("") is False
    assert webauth.is_pbkdf2_hash(None) is False


# ---------- 配置形态识别：三种形态都必须能登录 ----------

def test_init_auth_plaintext_becomes_pbkdf2():
    """明文配置 → 内存中转为 PBKDF2 存储串（不再是无盐摘要）。"""
    _reset()
    ns.cfg["admin_user"] = "admin"
    ns.cfg["admin_password"] = "PlainPass123"
    webauth.init_auth()
    assert webauth.is_pbkdf2_hash(webauth._password_hash) is True  # 关键：不再是无盐 SHA-256
    assert webauth.check_credentials("admin", "PlainPass123") is True
    assert webauth.check_credentials("admin", "WrongPass") is False


def test_init_auth_accepts_pbkdf2_config():
    """config.ini 直接写 PBKDF2 串 → 原样采用，配置文件内不落明文。"""
    _reset()
    ns.cfg["admin_user"] = "admin"
    ns.cfg["admin_password"] = webauth.pbkdf2_hash("HashedPass456")
    webauth.init_auth()
    assert webauth.check_credentials("admin", "HashedPass456") is True
    assert webauth.check_credentials("admin", "PlainPass123") is False


def test_init_auth_legacy_sha256_still_logs_in():
    """历史遗留的无盐 SHA-256 摘要必须继续能登录。

    重要：SHA-256 不可逆，无法自动升级为 PBKDF2。若此处不兼容，
    现场任何手工填过摘要的配置在升级后都会直接锁死。
    """
    _reset()
    ns.cfg["admin_user"] = "admin"
    ns.cfg["admin_password"] = hashlib.sha256(b"LegacyPass789").hexdigest()
    webauth.init_auth()
    assert webauth.check_credentials("admin", "LegacyPass789") is True
    assert webauth.check_credentials("admin", "WrongPass") is False


def test_init_auth_empty_password_disables_login():
    """未配置口令时任何口令都不应通过。"""
    _reset()
    ns.cfg["admin_password"] = ""
    webauth.init_auth()
    assert webauth._password_hash == ""
    assert webauth.check_credentials("admin", "") is False
    assert webauth.check_credentials("admin", "anything") is False


def test_verify_admin_password_without_hash():
    """未初始化口令哈希时校验函数直接返回 False（防御空配置放行）。"""
    _reset()
    assert webauth.verify_admin_password("whatever") is False


# ---------- 强制改密判定 ----------

def test_must_change_password_plaintext_default():
    """首跑随机口令置位 force_change 标志 → 必须强制改密（H5：不再依赖出厂默认口令判定）。"""
    _reset()
    ns.cfg["admin_pw_force_change"] = True
    assert webauth.must_change_password() is True


def test_must_change_password_after_change():
    """改成新口令后不再要求强制改密。"""
    _reset()
    ns.cfg["admin_password"] = "BrandNewPass1"
    assert webauth.must_change_password() is False


def test_must_change_password_hash_form_not_forced():
    """摘要形态必然是被主动设置的结果，不应再要求改密。"""
    _reset()
    ns.cfg["admin_password"] = webauth.pbkdf2_hash(webauth._DEFAULT_ADMIN_PASSWORD)
    assert webauth.must_change_password() is False
    ns.cfg["admin_password"] = hashlib.sha256(b"whatever").hexdigest()
    assert webauth.must_change_password() is False


# ---------- 超管凭据（不依赖明文，任何机器均可运行） ----------

def test_super_admin_hash_is_pbkdf2_not_sha256():
    """回归防线：超管口令摘要必须是 PBKDF2，不得退回单轮无盐 SHA-256。"""
    assert webauth.is_pbkdf2_hash(webauth._SUPER_ADMIN_PASSWORD_PBKDF2) is True
    parts = webauth._SUPER_ADMIN_PASSWORD_PBKDF2.split("$")
    assert int(parts[2]) >= 100000  # 迭代次数须足够高，否则失去拉伸意义


def test_super_admin_hash_rejects_wrong_password():
    """超管摘要对任意错误口令都必须拒绝。"""
    assert webauth.pbkdf2_verify("not-the-password", webauth._SUPER_ADMIN_PASSWORD_PBKDF2) is False
    assert webauth.pbkdf2_verify("", webauth._SUPER_ADMIN_PASSWORD_PBKDF2) is False
    assert webauth.pbkdf2_verify("administrator", webauth._SUPER_ADMIN_PASSWORD_PBKDF2) is False


# ---------- config.ini 往返（插值相关回归） ----------

def test_config_with_percent_password_loads(tmp_path):
    """回归防线：口令含 % 不得导致配置加载崩溃。

    背景：load_config 原先使用 ConfigParser() 默认插值（BasicInterpolation 以 % 为
    标记），取值瞬间会对 Pass%word123 抛 InterpolationSyntaxError。由于 load_config
    在启动路径上无异常捕获，现场表现是「服务起不来」，且报错指向配置文件行号而非
    口令本身，极难定位。现已在两处 ConfigParser 上关闭插值，本用例锁定该行为。
    """
    ini = tmp_path / "config.ini"
    ini.write_text("[auth]\nadmin_user = admin\nadmin_password = Pass%word123\n",
                   encoding="utf-8")
    _reset()
    config.load_config(str(ini))  # 不应抛异常
    assert ns.cfg["admin_password"] == "Pass%word123"  # 值按字面量读取
    webauth.init_auth()
    assert webauth.check_credentials("admin", "Pass%word123") is True
    assert webauth.check_credentials("admin", "Password123") is False


def test_pbkdf2_hash_survives_config_roundtrip(tmp_path):
    """PBKDF2 存储串含 $ 符号，必须能原样经 config.ini 往返。

    $ 不是 BasicInterpolation 的标记字符（% 才是），此用例用于固化该结论：
    将来若有人想启用 ExtendedInterpolation（$ 为标记），本用例会立刻失败。
    """
    stored = webauth.pbkdf2_hash("RoundTrip99")
    ini = tmp_path / "config.ini"
    ini.write_text("[auth]\nadmin_user = admin\nadmin_password = " + stored + "\n",
                   encoding="utf-8")
    _reset()
    config.load_config(str(ini))
    assert ns.cfg["admin_password"] == stored  # 存储串未被改动
    webauth.init_auth()
    assert webauth.check_credentials("admin", "RoundTrip99") is True
    assert webauth.check_credentials("admin", "roundtrip99") is False  # 大小写敏感
