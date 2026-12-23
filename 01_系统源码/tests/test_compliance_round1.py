# -*- coding: utf-8 -*-
"""第一轮合规修复的回归测试（H1/H2 密钥清单与脱敏、H6 白名单开关）。

这些测试锁定「改默认/补密钥后行为不变坏」：
  - H6：trusted_ips 为空时视为「未启用白名单」，允许所有来源；
        填写后只放行列表内的精确 IP / 网段；
  - H2：诊断包脱敏覆盖 SNMP 团体字、客户端 PSK 等，且对 config.ini 别名键与
        ns.cfg 的 JSON 导出两条路径都生效（单一真相源，漏补一项即测试失败）。
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntp_server as ns  # noqa: E402  先加载主模块，确保 config 完整初始化
import config  # noqa: E402
import report  # noqa: E402
import webauth  # noqa: E402
import web  # noqa: E402  Web 面板服务器（M1 同源校验）


@pytest.fixture()
def cfg():
    saved = ns.cfg
    ns.cfg = dict(ns.DEFAULTS)
    try:
        yield ns.cfg
    finally:
        ns.cfg = saved


def test_trusted_ips_disabled_by_default(cfg):
    # 留空（或仅空白）= 不启用白名单机制：允许所有来源，避免新装机被锁在面板外
    cfg["trusted_ips"] = ""
    assert webauth._is_trusted_ip("10.0.0.5") is True
    cfg["trusted_ips"] = "   "
    assert webauth._is_trusted_ip("10.0.0.5") is True
    cfg["trusted_ips"] = "127.0.0.1"
    assert webauth._is_trusted_ip("127.0.0.1") is True
    assert webauth._is_trusted_ip("10.0.0.5") is False
    cfg["trusted_ips"] = "192.168.0.0/24,127.0.0.1"
    assert webauth._is_trusted_ip("192.168.0.9") is True
    assert webauth._is_trusted_ip("10.9.9.9") is False


def test_mask_config_text_hides_secrets_via_ini_alias():
    # 用真实的 config.ini 别名键构造，确保「别名路径」也生效
    secret_lines = []
    for row in config.CONFIG_FIELDS:
        if row[0] in report._secret_mask_keys():
            secret_lines.append("%s = LEAKME" % row[2])
    text = "\n".join(secret_lines + ["stratum = 2", "# 注释行 password = nope"])
    masked = report._mask_config_text(text)
    assert "LEAKME" not in masked, "机密值泄漏到脱敏结果"
    assert "stratum = 2" in masked, "非敏感项被误脱敏"


def test_mask_config_text_hides_secrets_via_json():
    obj = {"snmp_community": "LEAKME", "client_mgmt_psk": "LEAKME", "stratum": 2}
    masked = report._mask_config_text(json.dumps(obj))
    assert "LEAKME" not in masked, "JSON 导出路径未脱敏"
    assert '"stratum": 2' in masked


def test_security_defaults_hardened():
    """安全默认值：HTTPS 默认开、客户端 PSK 出厂为空（首次运行随机生成），交付配置同步。"""
    assert ns.DEFAULTS.get("http_tls_enabled") is True
    assert ns.DEFAULTS.get("client_mgmt_psk") == ""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ini = os.path.join(root, "02_win系统程序", "服务端", "config.ini")
    with open(ini, encoding="utf-8") as f:
        text = f.read()
    assert "tls_enabled = true" in text, "交付配置未默认开启 HTTPS"
    assert "psk = 123" not in text, "交付配置仍残留弱 PSK 123"
    assert "admin_password = admin@123" not in text, "交付配置仍残留固定弱口令 admin@123"


def test_snmp_community_default_is_not_public():
    # H3：出厂默认值不得再是众所周知的 "public"，必须为空（首次运行随机生成并持久化）
    assert ns.DEFAULTS.get("snmp_community") == ""
    assert ns.DEFAULTS.get("snmp_trap_community") == ""
    assert "public" not in (ns.DEFAULTS.get("snmp_community", ""),
                            ns.DEFAULTS.get("snmp_trap_community", ""))


def test_ensure_secret_persisted_generates_and_writes(tmp_path, cfg):
    # H3：首次运行随机生成并落盘固化（单一真相源，不依赖调用方记得回写）
    # M4/L2：机密落盘后必须加密（不再以明文出现），且重新加载能还原明文
    cfg["snmp_community"] = ""  # 模拟出厂空值
    conf = tmp_path / "config.ini"
    saved_path = ns._config_path
    ns._config_path = str(conf)
    try:
        config.ensure_secret_persisted("snmp_community", lambda: "RANDOM-XYZ")
        assert ns.cfg["snmp_community"] == "RANDOM-XYZ"
        raw = conf.read_text(encoding="utf-8")
        # 机密不得再以 `key = RANDOM-XYZ` 明文形式落盘（enc:: 或 clr:: 包装）
        assert "snmp_community = RANDOM-XYZ" not in raw, "机密以明文落盘，违反 M4/L2"
        # 重新加载应还原明文（DPAPI 解密 / clr:: 去标记）
        ns.cfg["snmp_community"] = ""
        config.load_config(str(conf))
        assert ns.cfg["snmp_community"] == "RANDOM-XYZ", "机密加载后未还原明文"
    finally:
        ns._config_path = saved_path


def test_ensure_secret_persisted_keeps_existing(cfg, tmp_path):
    # 已配置的值不应被覆盖
    cfg["snmp_community"] = "already-set"
    conf = tmp_path / "config.ini"
    saved_path = ns._config_path
    ns._config_path = str(conf)
    try:
        config.ensure_secret_persisted("snmp_community", lambda: "SHOULD-NOT-USE")
        assert ns.cfg["snmp_community"] == "already-set"
    finally:
        ns._config_path = saved_path


def test_installer_defaults_match_single_source():
    # M3：安装器与主机程序共享同一份端口/开关默认值（单一真相源 defaults.PORT_DEFAULTS）
    import install_service  # noqa: E402
    from defaults import PORT_DEFAULTS  # noqa: E402
    inst = install_service.read_config_ports()
    for k in PORT_DEFAULTS:
        assert inst[k] == PORT_DEFAULTS[k], f"安装器默认 {k} 与单一真相源不一致"
        assert ns.DEFAULTS[k] == PORT_DEFAULTS[k], f"主机 DEFAULTS {k} 与单一真相源不一致"


def test_csrf_same_origin_helper():
    # M1：跨站 Origin/Referer 必须判为非同源被拒；同源或本地无头工具放行
    host = "127.0.0.1:18080"
    assert web._is_same_origin_request(None, None, host) is True
    assert web._is_same_origin_request("http://127.0.0.1:18080", None, host) is True
    assert web._is_same_origin_request(None, "http://127.0.0.1:18080/x", host) is True
    assert web._is_same_origin_request("http://evil.com", None, host) is False
    assert web._is_same_origin_request(None, "http://evil.com/x", host) is False
    assert web._is_same_origin_request("http://evil.com", "http://evil.com", host) is False
