# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】授权码和授权文件的"锁与钥匙"
# ======================================================================
# 服务端要验授权码、授权工具要生成授权码，两边必须用同一套算法，
# 所以把算法单独放在这个文件里，两边都来调用，避免各写一份对不上。
# 它做两件事：
#   · 授权码：把机器码、有效期等信息按固定算法算出一串短码；校验时
#     用同样算法再算一遍比对，对不上就是假的或不属于这台机器。
#   · 授权文件（.lic）：把内容打乱成一串看不懂的字符再存，附带一个
#     "防改动标记"；有人手改文件，验的时候就会被发现。
# 大致流程：生成 = 整理信息 → 加标记 → 打乱 → 转成文本；
# 校验 = 反过来解出信息 → 核对标记 → 看有效期 → 给出能不能用。
# 关键判断：文件被改过、已过期、机器码对不上，一律当作无效，不会放行。
# ======================================================================
"""License 文件加密与授权码生成工具（纯 Python 标准库实现）。

本模块同时被 ntp_server.py 与 license_tool.py 引用，保证两端使用的
授权签名密钥、授权码生成/校验逻辑、License 文件加解密逻辑完全一致。

License 文件安全设计：
- 内容并非 JSON 明文，而是经 HMAC-SHA256 计数器模式（HMAC-CTR）混淆后
  的 Base64 字符串，并附带 HMAC 认证标签。
- 该方案可防止用户直接读取/篡改 License 文件，且不依赖 cryptography 等
  第三方库，便于 PyInstaller 单文件打包。
- 如需更高强度，可后续升级为 AES-256-GCM（需要 cryptography 库）。

文件格式（外层为单行 Base64）：
  {
    "v": 1,
    "salt": "<base64>",
    "ct":   "<base64>",
    "mac":  "<hex>"
  }
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import struct
import sys  # 平台判定（Linux 机器指纹分支）
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

# ======================================================================
# 授权非对称签名（C1）：用 RSA 验签替代随包发布的硬编码对称密钥
# ======================================================================
# 出厂内置验签公钥；对应私钥离线保管，仅授权签发工具持有（产品内不落私钥）。
# 这样任何人拿到产品都无法再伪造授权码/License —— 缺私钥即无法生成合法签名。
_LICENSE_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtIyD1pJrrglluJshcfjS
DQnQCj93L3gIr5Vqr3N7mo4Ol3wZjgC/hoP04U1STkP9KRDfj7VRABYpTDd08co5
7MtKo4wAnmdeCyD1zFRopdPmaSCwQ7RcsfmBnef0WuYt4u0weecMEoGCMHjqteef
4MFg+EOXlMrEA7mqcLCYyb0CylDEPJtZugMD6EkYPdDPQD/+7OGV8Gse5fXJQzt4
9xvBn/fEA9PDKKahWb9S7rBukeotA6W0SOQQOuzYPVqwQympe6CldsiKVP+Ggtel
D42A4B/hItMBeebV3IFiZbi1GoZbZ8/rwrJlHGmiFOF6yuiwHEQWvm4wQL4J76Ut
3wIDAQAB
-----END PUBLIC KEY-----
"""

# 签发私钥：产品内为空（不可签名）；离线签发工具加载私钥后注入本变量，
# 单元测试则用临时密钥注入以验证验签逻辑。
_SIGNING_KEY_PEM = None


def set_signing_key(pem: str):
    """注入授权签发私钥（离线工具/测试用；产品运行时不持有私钥）。"""
    global _SIGNING_KEY_PEM
    _SIGNING_KEY_PEM = pem


def _canonical(payload: dict) -> bytes:
    """对除 sig 外的字段做确定性序列化，作为签名输入。"""
    d = {k: payload[k] for k in sorted(payload) if k != "sig"}
    return json.dumps(d, ensure_ascii=False, sort_keys=True).encode("utf-8")


def _sign(payload: dict) -> str:
    if not _SIGNING_KEY_PEM:
        raise RuntimeError("未配置授权签发私钥（私钥应离线保管，由签发工具注入）")
    priv = serialization.load_pem_private_key(_SIGNING_KEY_PEM.encode("utf-8"), password=None)
    sig = priv.sign(_canonical(payload), padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def _verify_sig(payload: dict, sig_b64: str) -> bool:
    if not sig_b64:
        return False
    try:
        pub = serialization.load_pem_public_key(_LICENSE_PUBLIC_KEY_PEM)
        pub.verify(base64.b64decode(sig_b64), _canonical(payload),
                   padding.PKCS1v15(), hashes.SHA256())
        return True
    except Exception:
        return False

# ======================================================================
# 授权签名密钥（分段拼接后 SHA256，增加静态逆向分析难度）
# ======================================================================
_LK = [b"WN", b"TP", b"-S", b"rv", b"-L", b"c0", b"py", b"24"]
_LK_SECRET = hashlib.sha256(b"".join(_LK)).digest()

# License 加密的额外盐前缀（与 _LK_SECRET 一起派生）
_LICENSE_SALT_PREFIX = b"WIN_NTP_SERVER_LICENSE_V1"


# ======================================================================
# 公共辅助函数
# ======================================================================
def clean_code(code: str) -> str:
    """标准化码字符串：去分隔符、空格，转大写。"""
    return code.replace("-", "").replace(" ", "").strip().upper()


# ======================================================================
# 机器指纹 / 机器码（单一真源）
# ======================================================================
# 为什么必须放在这里、且服务端与授权工具都调它：
#   机器码决定"授权码属于哪台机器"。曾经服务端与授权工具各写一份算法，
#   两者取 C 盘卷序列号的格式不同（服务端 %08X vs 工具读 vol 命令原文），
#   同一台机器算出两个不同机器码 —— 在服务器上跑工具读码去签发，签出来的
#   授权码永远"机器码不匹配"，现场会反复重签也激活不了。
#   现在只保留这一份实现，两边共用，从根上消除漂移。
def _linux_machine_id() -> str:
    """读取 Linux 稳定机器标识（/etc/machine-id 优先，其次 dbus 副本）。"""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip().lower()
            if val:
                return val
        except OSError:
            continue
    return "none"


def get_machine_fingerprint() -> str:
    """获取本机硬件指纹：Windows=MachineGuid+MAC+卷序列号+计算机名；Linux=machine-id+MAC+主机名。"""
    parts = []

    if sys.platform != "win32":
        # Linux 分支：machine-id（系统安装时生成、重启不变）+ MAC + 主机名，算法稳定可复算
        parts.append("GUID:" + _linux_machine_id())
        try:
            import uuid as _uuid
            parts.append("MAC:%012x" % _uuid.getnode())
        except Exception:
            parts.append("MAC:none")
        try:
            import platform as _platform
            parts.append("HOST:" + _platform.node().upper())
        except Exception:
            parts.append("HOST:none")
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    # 1. Windows Machine GUID（注册表，安装时生成，唯一且稳定）
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography")
        guid, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        parts.append("GUID:" + str(guid).strip().lower())
    except Exception:
        parts.append("GUID:none")

    # 2. MAC 地址
    try:
        import uuid as _uuid
        parts.append("MAC:%012x" % _uuid.getnode())
    except Exception:
        parts.append("MAC:none")

    # 3. C 盘卷序列号（直接用 Windows API 读，格式固定为 8 位十六进制）
    try:
        import ctypes
        _name = ctypes.create_unicode_buffer(1024)
        _serial = ctypes.c_ulong(0)
        ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p("C:\\"), _name, 1024,
            ctypes.byref(_serial), None, None, None, 0)
        parts.append("VOL:%08X" % _serial.value)
    except Exception:
        parts.append("VOL:none")

    # 4. 计算机名
    try:
        parts.append("HOST:" + os.environ.get("COMPUTERNAME", "unknown").upper())
    except Exception:
        parts.append("HOST:none")

    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def get_machine_code() -> str:
    """从硬件指纹生成人类可读的机器码（XXXX-XXXX-XXXX-XXXX）。"""
    code = get_machine_fingerprint()[:16].upper()  # 取前 8 字节 = 16 hex chars
    return f"{code[:4]}-{code[4:8]}-{code[8:12]}-{code[12:16]}"


def _derive_key(salt: bytes) -> bytes:
    """用 PBKDF2-HMAC-SHA256 派生 32 字节加密密钥。"""
    return hashlib.pbkdf2_hmac("sha256", _LK_SECRET + _LICENSE_SALT_PREFIX, salt, 100000, 32)


def _keystream(key: bytes, length: int) -> bytes:
    """HMAC-SHA256 计数器模式生成伪随机密钥流。"""
    blocks = []
    counter = 0
    generated = 0
    while generated < length:
        block = hmac.new(key, struct.pack(">I", counter), hashlib.sha256).digest()
        blocks.append(block)
        generated += len(block)
        counter += 1
    return b"".join(blocks)[:length]


# ======================================================================
# License 文件加解密
# ======================================================================
def encrypt_license(plain: dict) -> str:
    """把 License 字典加密为单行 Base64 字符串。"""
    salt = os.urandom(16)
    key = _derive_key(salt)
    plain_bytes = json.dumps(plain, ensure_ascii=False).encode("utf-8")
    ks = _keystream(key, len(plain_bytes))
    cipher = bytes(a ^ b for a, b in zip(plain_bytes, ks))
    mac = hmac.new(key, cipher, hashlib.sha256).hexdigest().upper()
    payload = {
        "v": 1,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ct": base64.b64encode(cipher).decode("ascii"),
        "mac": mac,
    }
    token_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(token_json).decode("ascii")


def decrypt_license(token: str) -> dict | None:
    """解密 Base64 License 字符串，验证 MAC 与 RSA 签名，返回字典；失败返回 None。"""
    try:
        payload_bytes = base64.b64decode(token, validate=True)
        payload = json.loads(payload_bytes.decode("utf-8"))
        if payload.get("v") != 1:
            return None
        salt = base64.b64decode(payload["salt"])
        cipher = base64.b64decode(payload["ct"])
        expected_mac = payload["mac"].upper()
        key = _derive_key(salt)
        actual_mac = hmac.new(key, cipher, hashlib.sha256).hexdigest().upper()
        if not hmac.compare_digest(actual_mac, expected_mac):
            return None
        ks = _keystream(key, len(cipher))
        plain_bytes = bytes(a ^ b for a, b in zip(cipher, ks))
        data = json.loads(plain_bytes.decode("utf-8"))
        # C1：.lic 文件必须携带有效 RSA 签名（不可重放、非对称），否则拒绝激活，防伪造/篡改
        if not _verify_sig(data, data.get("sig", "")):
            logging.warning("License 文件签名校验失败（可能被篡改或非官方签发），拒绝激活")
            return None
        return data
    except Exception as e:
        logging.warning("License 文件解密失败（授权文件可能损坏或被篡改）: %s", e)
        return None


# ======================================================================
# 授权码生成与验证
# ======================================================================
def generate_auth_code(machine_code: str, expire_date: str) -> str:
    """生成授权码（C1：RSA 签名信封，替代旧 HMAC 短码）。

    结构（base64(json)）：{"p": {"machine_code":..,"expire":..}, "sig": "<rsa-b64>"}
    校验时验 RSA 签名，从根本上杜绝"随包泄露的对称密钥可伪造授权码"问题。
    :raises RuntimeError: 未注入授权签发私钥时（私钥应离线保管）
    """
    if not _SIGNING_KEY_PEM:
        raise RuntimeError("未配置授权签发私钥（私钥应离线保管，由签发工具注入）")
    payload = {"machine_code": machine_code, "expire": expire_date}
    envelope = {"p": payload, "sig": _sign(payload)}
    return base64.b64encode(json.dumps(envelope, ensure_ascii=False).encode("utf-8")).decode("ascii")


def verify_auth_code(machine_code: str, auth_code: str):
    """验证授权码是否匹配指定机器码且未过期（C1：验 RSA 签名）。

    :return: (valid: bool, message: str, expire_date_str: str|None)
             expire_date_str 为 "PERMANENT" 表示永久授权
    """
    try:
        envelope = json.loads(base64.b64decode(auth_code).decode("utf-8"))
        payload = envelope.get("p", {})
        if not _verify_sig(payload, envelope.get("sig", "")):
            return False, "授权码签名无效（可能被篡改或非官方签发）", None
        mc = payload.get("machine_code")
        if clean_code(mc or "") != clean_code(machine_code):
            return False, f"授权码与本机机器码不匹配（{mc} != {machine_code}）", None
        expire = payload.get("expire", "PERMANENT")
        if expire != "PERMANENT":
            now = datetime.now()
            exp_dt = datetime.strptime(expire, "%Y-%m-%d")
            if now > exp_dt + timedelta(days=1):
                return False, f"授权已过期（到期日期: {expire}）", expire
            remaining = (exp_dt - now.replace(hour=0, minute=0, second=0, microsecond=0)).days
            return True, f"授权有效（到期: {expire}，剩余 {remaining} 天）", expire
        return True, "永久授权", "PERMANENT"
    except Exception as e:
        return False, f"授权码格式非法: {e}", None


# ======================================================================
# License 文件便捷接口
# ======================================================================
def create_license_data(machine_code: str, expire_date: str,
                        license_id: str = "", customer: str = "") -> dict:
    """创建一条完整的 License 数据（含授权码，并附 RSA 签名供解密后验真）。"""
    data = {
        "machine_code": machine_code,
        "auth_code": generate_auth_code(machine_code, expire_date),
        "expire_date": expire_date,
        "activated_at": datetime.now().isoformat(),
        "license_id": license_id,
        "customer": customer,
    }
    if _SIGNING_KEY_PEM:
        data["sig"] = _sign(data)  # C1：对整份 License 数据签名，解密后验真
    return data


def save_license_file(path: str, machine_code: str, expire_date: str,
                      license_id: str = "", customer: str = "") -> str:
    """生成并保存加密的 .lic 文件，返回写入的授权码。"""
    data = create_license_data(machine_code, expire_date, license_id, customer)
    token = encrypt_license(data)
    with open(path, "w", encoding="utf-8") as f:
        f.write(token)
    return data["auth_code"]


def load_license_file(path: str) -> dict | None:
    """读取加密的 .lic 文件并解密。"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            token = f.read().strip()
        return decrypt_license(token)
    except Exception:
        return None
