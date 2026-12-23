# -*- coding: utf-8 -*-
"""授权算法单元测试。"""
import pytest  # 导入 pytest 测试框架
from datetime import datetime, timedelta  # 从 datetime 模块导入指定对象
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

import ntp_server as ns  # 导入被测模块
import licensing  # 域模块：符号已从主模块搬到这里
import license_crypto as lc  # 加解密域：C1 验签公钥/私钥所在模块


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


def test_clean_code_normalizes_input():
    """clean_code 应去除分隔符、空格并转大写。"""
    assert ns.clean_code("a1b2-c3d4 ") == "A1B2C3D4"
    assert ns.clean_code("  ab cd  ") == "ABCD"


def test_generate_and_verify_permanent_auth_code():
    """永久授权码（expire_date='PERMANENT'）应能正确生成并验证通过。"""
    machine_code = "A1B2-C3D4-E5F6-7890"
    auth = ns.generate_auth_code(machine_code, "PERMANENT")
    assert isinstance(auth, str)
    assert len(auth) > 24  # RSA 信封经 base64 后远长于旧短码
    valid, msg, expire = ns.verify_auth_code(machine_code, auth)
    assert valid is True
    assert expire == "PERMANENT"
    assert "永久授权" in msg


def test_generate_and_verify_dated_auth_code():
    """限期授权码应携带到期日期并能验证通过。"""
    machine_code = "1234-5678-90AB-CDEF"
    expire = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
    auth = ns.generate_auth_code(machine_code, expire)
    valid, msg, ret_expire = ns.verify_auth_code(machine_code, auth)
    assert valid is True
    assert ret_expire == expire
    assert "剩余" in msg


def test_verify_auth_code_fails_for_wrong_machine():
    """授权码与机器码不匹配时应验证失败。"""
    auth = ns.generate_auth_code("AAAA-BBBB-CCCC-DDDD", "PERMANENT")
    valid, msg, expire = ns.verify_auth_code("1111-2222-3333-4444", auth)
    assert valid is False
    assert "不匹配" in msg


def test_verify_auth_code_fails_for_expired():
    """过期授权码应验证失败。"""
    machine_code = "A1B2-C3D4-E5F6-7890"
    expire = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    auth = ns.generate_auth_code(machine_code, expire)
    valid, msg, _ = ns.verify_auth_code(machine_code, auth)
    assert valid is False
    assert "已过期" in msg


def test_machine_code_format():
    """机器码应为 XXXX-XXXX-XXXX-XXXX 格式。"""
    code = licensing.get_machine_code()
    assert isinstance(code, str)
    parts = code.split("-")
    assert len(parts) == 4
    assert all(len(p) == 4 and p.isalnum() for p in parts)
