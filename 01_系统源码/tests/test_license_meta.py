# -*- coding: utf-8 -*-
"""授权编号 / 客户名称（.lic 展示字段）的落盘、续期沿用与升级回填。

背景（真实缺陷，v1.4.5 现场）
------------------------------
授权工具生成 .lic 时允许填写「授权编号」「客户名称」，这两个值确实被写进了
加密文件；但服务端 `save_activation()` 只落盘 4 个键
（machine_code / auth_code / expire_date / activated_at），把这两个字段直接丢掉，
面板「授权管理」也没有展示位。结果是：管理员在授权工具里填了客户信息，
激活后在系统里看不到，误以为 lic 生成有问题。

本文件守住四件事：
  1) .lic 激活时这两个字段必须落盘，并出现在激活详情里；
  2) 用**授权码**续期时不得把已有的客户信息抹掉（授权码本身不含这两项）；
  3) 旧版 activation.dat（只有 4 个键）升级后能从目录里的 .lic 补齐；
  4) 面板数据源与展示位确实接上了这两个字段（防后端通了、前端漏接）。
"""
import io  # 读取前端/接口源码做静态契约断言
import json  # 读写 activation.dat
import os  # 路径处理
import tempfile  # 临时目录
from datetime import datetime, timedelta  # 构造到期日

import pytest  # 测试框架
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

import ntp_server as ns  # 被测主模块
import licensing  # 授权域
import license_crypto as lc  # 加解密域：生成测试用授权码与 .lic 文件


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

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # 01_系统源码/ 目录
ACTIVATION_NAME = "activation.dat"  # 激活文件名（与本域默认一致）


@pytest.fixture
def lic_env(monkeypatch):
    """把激活文件与 .lic 扫描目录都指向临时目录，避免动到开发机的授权状态。

    `_scan_license_files()` 扫的是 `ns.BASE_DIR`，`check_activation()` 读写的路径
    来自配置项 activation_file —— 两者都要重定向，否则测试会读/写真实环境。
    """
    tmp = tempfile.mkdtemp(prefix="ntp_licmeta_")  # 本次用例专用的临时目录
    cfg = dict(ns.DEFAULTS)  # 复制默认配置，避免污染全局配置对象
    cfg["activation_file"] = os.path.join(tmp, ACTIVATION_NAME)  # 激活文件落到临时目录
    monkeypatch.setattr(ns, "cfg", cfg)  # 重定向配置
    monkeypatch.setattr(ns, "BASE_DIR", tmp)  # 重定向 .lic 扫描目录
    monkeypatch.setattr(licensing, "_activation_info", {})  # 清空激活详情
    monkeypatch.setattr(licensing, "_activated", False)  # 重置激活标记
    monkeypatch.setattr(licensing, "_in_grace", False)  # 重置试用期标记
    return tmp


def _read_activation(tmp: str) -> dict:
    """读取落盘的 activation.dat。"""
    with io.open(os.path.join(tmp, ACTIVATION_NAME), encoding="utf-8") as f:
        return json.load(f)


def _write_old_style_activation(tmp: str, mc: str, auth_code: str, expire: str):
    """写一份"旧版本格式"的 activation.dat：只有 4 个键，没有授权编号/客户名称。"""
    with io.open(os.path.join(tmp, ACTIVATION_NAME), "w", encoding="utf-8") as f:
        json.dump({"machine_code": mc, "auth_code": auth_code, "expire_date": expire,
                   "activated_at": "2026-01-01T00:00:00"}, f, ensure_ascii=False, indent=2)


# ---------- 1. .lic 激活：两个字段必须落盘 ----------

def test_save_activation_persists_license_meta(lic_env):
    """.lic 激活（传入两个字段）时，必须写进 activation.dat 与激活详情。"""
    licensing.save_activation("ABCD-EFGH-IJKL-MNOP-QRST", "2030-01-01",
                              "LIC-2026-0001", "冠洲集团")

    on_disk = _read_activation(lic_env)
    assert on_disk["license_id"] == "LIC-2026-0001", "授权编号未落盘"
    assert on_disk["customer"] == "冠洲集团", "客户名称未落盘"
    # 面板读的是内存里的激活详情，同样要带上
    assert licensing._activation_info["license_id"] == "LIC-2026-0001"
    assert licensing._activation_info["customer"] == "冠洲集团"


def test_save_activation_blank_values_are_written_as_blank(lic_env):
    """lic 里确实没填时写空串 —— 空串表示"文件里就是空的"，与 None（沿用旧值）语义不同。"""
    licensing.save_activation("ABCD-EFGH-IJKL-MNOP-QRST", "2030-01-01", "", "")

    on_disk = _read_activation(lic_env)
    assert on_disk["license_id"] == ""
    assert on_disk["customer"] == ""


# ---------- 2. 授权码续期：不得抹掉已有客户信息 ----------

def test_renewal_by_auth_code_keeps_existing_license_meta(lic_env):
    """授权码方式续期（不携带这两个字段）时，已有的授权编号/客户名称必须保留。

    这是现场最常见的情况：先上传 .lic 激活，后续到期用授权码续期 —— 若续期把客户
    信息清空，面板会在续期当天突然变成空白。
    """
    licensing.save_activation("AAAA-BBBB-CCCC-DDDD-EEEE", "2030-01-01",
                              "LIC-2026-0001", "冠洲集团")
    licensing.save_activation("FFFF-GGGG-HHHH-IIII-JJJJ", "2031-01-01")  # 授权码续期

    on_disk = _read_activation(lic_env)
    assert on_disk["auth_code"] == "FFFF-GGGG-HHHH-IIII-JJJJ", "续期未更新授权码"
    assert on_disk["expire_date"] == "2031-01-01", "续期未更新到期日"
    assert on_disk["license_id"] == "LIC-2026-0001", "续期把授权编号抹掉了"
    assert on_disk["customer"] == "冠洲集团", "续期把客户名称抹掉了"


def test_license_file_with_blank_meta_overrides_previous(lic_env):
    """.lic 激活以文件为准：新文件没填，就把旧值清空（避免显示出上一个客户的名称）。"""
    licensing.save_activation("AAAA-BBBB-CCCC-DDDD-EEEE", "2030-01-01", "LIC-OLD", "旧客户")
    licensing.save_activation("FFFF-GGGG-HHHH-IIII-JJJJ", "2031-01-01", "", "")

    on_disk = _read_activation(lic_env)
    assert on_disk["license_id"] == ""
    assert on_disk["customer"] == ""


# ---------- 3. 升级兼容：旧 activation.dat 从 .lic 回填 ----------

def test_check_activation_backfills_meta_from_license_file(lic_env):
    """旧格式 activation.dat（无这两个键）+ 目录里有本机有效 .lic → 启动时补齐并回写。

    返回值不作断言重点，重点是：补齐后内存与文件里都有值，且 message 这类运行期
    展示字段不落盘。
    """
    mc = licensing.get_machine_code()
    expire = (datetime.now() + timedelta(days=200)).strftime("%Y-%m-%d")
    auth_code = lc.generate_auth_code(mc, expire)
    _write_old_style_activation(lic_env, mc, auth_code, expire)
    lc.save_license_file(os.path.join(lic_env, "server.lic"), mc, expire, "LIC-BF-01", "冠洲集团")

    assert licensing.check_activation() is True

    assert licensing._activation_info["license_id"] == "LIC-BF-01", "授权编号未回填"
    assert licensing._activation_info["customer"] == "冠洲集团", "客户名称未回填"
    # 回写：一次升级到位，之后 .lic 文件不驻留目录也不影响
    on_disk = _read_activation(lic_env)
    assert on_disk["license_id"] == "LIC-BF-01"
    assert on_disk["customer"] == "冠洲集团"
    assert "message" not in on_disk, "message 是运行期展示字段，不应写进 activation.dat"


def test_backfill_does_not_touch_authorization_facts(lic_env):
    """回填只补展示字段：授权码与到期日仍以 activation.dat 为准。

    反例风险：目录里放了一个"更长有效期"的 lic，若回填顺手覆盖到期日，等于用文件
    绕过授权记录 —— 这是不能接受的行为。
    """
    mc = licensing.get_machine_code()
    dat_expire = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
    lic_expire = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")
    dat_code = lc.generate_auth_code(mc, dat_expire)
    _write_old_style_activation(lic_env, mc, dat_code, dat_expire)
    lc.save_license_file(os.path.join(lic_env, "longer.lic"), mc, lic_expire, "LIC-OTHER", "别家客户")

    assert licensing.check_activation() is True

    assert licensing._activation_info["auth_code"] == dat_code, "授权码被 .lic 覆盖了"
    assert licensing._activation_info["expire_date"] == dat_expire, "到期日被 .lic 覆盖了"
    assert licensing._activation_info["customer"] == "别家客户", "展示字段仍应补齐"


def test_check_activation_without_license_file_keeps_meta_blank(lic_env):
    """目录里没有 .lic 时，回填不生效也不报错，字段保持空串。"""
    mc = licensing.get_machine_code()
    expire = (datetime.now() + timedelta(days=100)).strftime("%Y-%m-%d")
    _write_old_style_activation(lic_env, mc, lc.generate_auth_code(mc, expire), expire)

    assert licensing.check_activation() is True

    assert licensing._activation_info.get("license_id", "") == ""
    assert licensing._activation_info.get("customer", "") == ""
    on_disk = _read_activation(lic_env)
    # 无可补内容时不回写：旧文件保持原样（仍缺这两个键），面板靠接口的 setdefault 兜底
    assert on_disk.get("license_id", "") == "", "无 lic 可补时不应写回文件"


def test_backfill_skipped_when_meta_already_present(lic_env):
    """两项都有值时不做多余的扫描（_scan_license_files 里有一万轮 PBKDF2，代价不低）。"""
    mc = licensing.get_machine_code()
    expire = (datetime.now() + timedelta(days=100)).strftime("%Y-%m-%d")
    licensing.save_activation(lc.generate_auth_code(mc, expire), expire, "LIC-KEEP", "保留客户")

    calls = {"n": 0}
    real_scan = licensing._scan_license_files

    def _counting_scan():
        calls["n"] += 1
        return real_scan()

    licensing._scan_license_files = _counting_scan
    try:
        assert licensing.check_activation() is True
    finally:
        licensing._scan_license_files = real_scan

    assert calls["n"] == 0, "已有授权编号与客户名称时不应再扫描 .lic"
    assert licensing._activation_info["customer"] == "保留客户"


# ---------- 4. 接口与面板：字段确实接通 ----------

def test_license_status_route_exposes_meta_fields():
    """面板数据源 /api/license-status 必须显式带出这两个字段。

    这条是"接口契约"断言：数据层写对了但接口没透出，面板照样是空的
    （前端读的是接口响应，不是 activation.dat）。
    """
    with io.open(os.path.join(CODE_DIR, "web.py"), encoding="utf-8") as f:
        src = f.read()
    start = src.index('p.path == "/api/license-status"')  # 定位该分支
    seg = src[start:start + 1200]  # 分支很短，取足够覆盖到 return
    assert 'info.setdefault("license_id", "")' in seg, "接口未透出 license_id"
    assert 'info.setdefault("customer", "")' in seg, "接口未透出 customer"


def test_dashboard_license_panel_renders_meta_fields():
    """面板「授权管理」必须有授权编号/客户名称的展示位并绑定数据。

    反例正是本次缺陷：后端存了值，面板却无处可显示 —— 用户视角等同于"看不到"。
    """
    with io.open(os.path.join(CODE_DIR, "frontend", "dashboard.html"), encoding="utf-8") as f:
        src = f.read()
    for marker in ('id="licId"', 'id="licCustomer"'):
        assert marker in src, "面板缺少展示位: %s" % marker
    assert "$('licId').textContent = d.license_id" in src, "授权编号未绑定接口字段"
    assert "$('licCustomer').textContent = d.customer" in src, "客户名称未绑定接口字段"


def test_activation_upload_passes_meta_to_save_activation():
    """/api/activate 的 .lic 分支必须把解密出的两个字段传给 save_activation。

    这是本次缺陷的**原始断点**：接口解密出了 data（含这两个键）却只传了
    auth_code 与 expire_date，字段在这一步静默丢失。
    """
    with io.open(os.path.join(CODE_DIR, "web.py"), encoding="utf-8") as f:
        src = f.read()
    # 精确定位到分支里的那句判断：文件前半部分的 _multipart_parts 文档也提到 multipart
    start = src.index('content_type.startswith("multipart/form-data")')
    seg = src[start:start + 3000]
    assert 'data.get("license_id", "")' in seg, "未把授权编号传给 save_activation"
    assert 'data.get("customer", "")' in seg, "未把客户名称传给 save_activation"
