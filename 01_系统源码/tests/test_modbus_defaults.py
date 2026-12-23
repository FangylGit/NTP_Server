# -*- coding: utf-8 -*-
"""Modbus TCP 转发的**默认值单一来源**守门测试（v1.6.5 新增）。

【为什么需要这个文件】
"默认关闭、端口 5020、从站地址 1"这三个默认值在本项目里散落在**五处**：
  ① `ntp_server.DEFAULTS`            —— 运行期的真正来源
  ② `客户端文件/config.ini` [modbus] —— 交付到现场的配置
  ③ `frontend/parts/cfg-script.js`   —— 面板回填的兜底值
  ④ `install_service.read_config_ports()` —— 安装器读不到 config.ini 时的兜底
  ⑤ `report.py` / `ntp_server.py` 里 `cfg.get("modbus_port", ...)` 的兜底

历史上这五处就是**各写各的**：v1.6.4 之前默认值是 501 / 从站 2，
而 `install_service` 的兜底却写着 `modbus_enabled=True` —— 装的时候没带 config.ini，
就会开出一条"程序根本不会监听"的防火墙规则，且面板显示"Modbus 未启用"，排查方向全跑偏。

这类缺陷 `py_compile` 查不出、单测也不会红（每处自己都"自洽"），
只有把五处放在一起比对才能拦住，故固化为门禁。
"""
import os
import re
import sys
import tempfile

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(CODE_DIR)
sys.path.insert(0, CODE_DIR)
sys.path.insert(0, os.path.join(CODE_DIR, "tools"))

import ntp_server as ns  # noqa: E402  主模块（DEFAULTS 单一来源）
import adminops  # noqa: E402  配置保存链路（restart 提示的真依据）
import install_service  # noqa: E402  安装器（兜底默认值）
import report  # noqa: E402  状态接口（兜底默认值）
import config  # noqa: E402  配置域（CONFIG_SCHEMA）

CLIENT_INI = os.path.join(ROOT, "02_win系统程序", "服务端", "config.ini")

# 期望的默认值（改这三个数时，本文件与 ①~⑤ 五处必须同步改）
EXPECT_ENABLED = False   # 默认关闭
EXPECT_PORT = 5020       # 默认端口 5020
EXPECT_UNIT = 1          # 默认从站地址 1
EXPECT_BASE = 0          # 寄存器基址


def _panel_js():
    """取面板 JS 的最终文本（展开 parts include，与门禁/构建同一份解析器）。"""
    from frontend_parts import read_page
    page = read_page("dashboard.html")
    m = re.search(r"loadConfig[\s\S]*", page)
    assert m, "dashboard.html 里找不到 loadConfig"
    return m.group(0)


# ---------------------------------------------------------------- ① 源码 DEFAULTS
def test_source_defaults_are_expected():
    """ntp_server.DEFAULTS 必须是本测试锁定的三个默认值。"""
    assert ns.DEFAULTS["modbus_enabled"] is EXPECT_ENABLED
    assert ns.DEFAULTS["modbus_port"] == EXPECT_PORT
    assert ns.DEFAULTS["modbus_unit_id"] == EXPECT_UNIT
    assert ns.DEFAULTS["modbus_base_addr"] == EXPECT_BASE


# ---------------------------------------------------------------- ② 交付 config.ini
def test_delivered_ini_matches_source_defaults():
    """交付 config.ini 的 [modbus] 段必须与源码 DEFAULTS 一致（否则现场行为与源码不符）。"""
    assert os.path.exists(CLIENT_INI), f"交付配置不存在：{CLIENT_INI}"
    cp = config.ini_util.read_ini(CLIENT_INI)
    assert cp.getboolean("modbus", "enabled") is EXPECT_ENABLED, \
        "交付 config.ini 的 modbus enabled 与源码默认值不一致"
    assert cp.getint("modbus", "port") == EXPECT_PORT, \
        "交付 config.ini 的 modbus port 与源码默认值不一致"
    assert cp.getint("modbus", "unit_id") == EXPECT_UNIT, \
        "交付 config.ini 的 modbus unit_id 与源码默认值不一致"


# ---------------------------------------------------------------- ③ 面板回填兜底
def test_panel_fallback_matches_source_defaults():
    """面板 loadConfig 的兜底值必须与源码一致。

    否则后端某天漏返回某个字段时，面板会把**另一个**端口/地址显示出来，
    用户点"保存"就把这个错值写进 config.ini 了 —— 静默且不可逆。
    """
    js = _panel_js()
    port = re.search(r"\$\('cfgModbusPort'\)\.value\s*=\s*d\.modbus_port\s*\?\?\s*(\d+)", js)
    unit = re.search(r"\$\('cfgModbusUnitId'\)\.value\s*=\s*d\.modbus_unit_id\s*\?\?\s*(\d+)", js)
    assert port, "cfgModbusPort 的回填写法已变，请同步更新本测试"
    assert unit, "cfgModbusUnitId 的回填写法已变，请同步更新本测试"
    assert int(port.group(1)) == EXPECT_PORT, \
        f"面板端口兜底是 {port.group(1)}，应为 {EXPECT_PORT}"
    assert int(unit.group(1)) == EXPECT_UNIT, \
        f"面板从站地址兜底是 {unit.group(1)}，应为 {EXPECT_UNIT}"


def test_panel_enabled_fallback_is_fail_closed():
    """面板的"启用"回填必须 fail-closed：字段缺失/非 true 一律显示停用。

    原写法 `String(d.modbus_enabled !== false)` 在字段缺失时会显示**启用**，
    而真实运行态是关闭的 —— 用户看见"启用"就以为开着。
    """
    js = _panel_js()
    line = re.search(r"\$\('cfgModbusEnabled'\)\.value\s*=\s*([^;]+);", js)
    assert line, "找不到 cfgModbusEnabled 的回填语句"
    expr = line.group(1)
    assert "!==" not in expr, \
        f"启用回填仍用 !== 判定（缺失即为真）：{expr}"
    assert "=== true" in expr or "== 'true'" in expr or '== "true"' in expr, \
        f"启用回填未做 fail-closed 判定：{expr}"


# ---------------------------------------------------------------- ④ 安装器兜底
def test_installer_fallback_matches_source_defaults(tmp_path, monkeypatch):
    """安装器在读不到 config.ini 时的兜底值必须与源码一致（含 enabled=False）。

    这是本文件要挡住的**头号真事故**：enabled 兜底写成 True 时，
    安装脚本会去开防火墙放行 Modbus 端口，而程序因为默认关闭压根不监听 ——
    现场表现为"规则建好了却连不上"，且面板显示未启用。
    """
    monkeypatch.setattr(install_service, "BASE_DIR", str(tmp_path))  # 指向空目录 → 走兜底分支
    ports = install_service.read_config_ports()
    assert ports["modbus_enabled"] is EXPECT_ENABLED, \
        f"安装器兜底 modbus_enabled={ports['modbus_enabled']}，应为 False（fail-closed）"
    assert ports["modbus_port"] == EXPECT_PORT
    assert ports["modbus_unit_id"] == EXPECT_UNIT
    assert ports["modbus_base_addr"] == EXPECT_BASE


# ---------------------------------------------------------------- ⑤ 运行期 .get 兜底
def test_runtime_get_fallbacks_match_source_defaults():
    """状态接口里 cfg.get("modbus_port", 兜底) 的兜底也必须一致。

    这里不只做正则比对，而是**真的把键从 ns.cfg 里摘掉再调 api_status()**：
    兜底值错 = 面板显示的端口/从站地址与实际监听的不一致，且全程零报错。
    """
    saved = dict(ns.cfg)
    try:
        ns.cfg.pop("modbus_port", None)
        ns.cfg.pop("modbus_unit_id", None)
        mb = report.api_status()["modbus"]
        assert mb["port"] == EXPECT_PORT, f"端口兜底是 {mb['port']}，应为 {EXPECT_PORT}"
        assert mb["unit_id"] == EXPECT_UNIT, f"从站地址兜底是 {mb['unit_id']}，应为 {EXPECT_UNIT}"
        assert mb["enabled"] is False, "启用兜底应为 False（fail-closed）"
    finally:
        ns.cfg.clear()
        ns.cfg.update(saved)

    src = open(os.path.join(CODE_DIR, "report.py"), encoding="utf-8").read()
    ports = re.findall(r'cfg\.get\("modbus_port",\s*(\d+)\)', src)
    assert ports, "report.py 里找不到 modbus_port 的兜底写法"
    assert set(ports) == {str(EXPECT_PORT)}, f"report.py 兜底端口不一致：{ports}"
    units = re.findall(r'cfg\.get\("modbus_unit_id",\s*(\d+)\)', src)
    assert set(units) == {str(EXPECT_UNIT)}, f"report.py 兜底从站地址不一致：{units}"


def test_startup_port_check_fallback_matches():
    """启动自检里的 Modbus 端口/开关兜底也必须一致（否则提示的端口是另一个）。"""
    src = open(os.path.join(CODE_DIR, "ntp_server.py"), encoding="utf-8").read()
    ports = re.findall(r'cfg\.get\("modbus_port",\s*(\d+)\)', src)
    assert set(ports) == {str(EXPECT_PORT)}, f"ntp_server.py 兜底端口不一致：{ports}"
    assert 'cfg.get("modbus_enabled", True)' not in src, \
        "启动自检里 modbus_enabled 兜底仍是 True（应为 False，fail-closed）"


# ---------------------------------------------------------------- 契约未走样
def test_backend_storage_format_unchanged():
    """端口/从站地址仍以单个整型存放（面板存的就是这个值），不得改成列表或字符串拼接。

    这条是"改默认值"不该顺手改格式的护栏：一旦把 unit_id 存成文本，
    modbus.py 里的 `int(ns.cfg[...])` 与 PLC 侧寄存器映射会一起漂。
    """
    schema = config.CONFIG_SCHEMA
    for key in ("modbus_port", "modbus_unit_id", "modbus_base_addr"):
        assert schema[key][3] == "int", f"{key} 的 schema 类型变成了 {schema[key][3]}"


def test_save_reports_restart_for_listening_switch():
    """真的调一次保存：改 Modbus 开关必须回报 need_restart（否则用户以为已生效）。"""
    saved = dict(ns.cfg)
    tmp_ini = os.path.join(tempfile.gettempdir(), "_mb_defaults_save.ini")
    saved_path, saved_mtime = ns._config_path, ns._config_mtime
    try:
        with open(tmp_ini, "w", encoding="utf-8") as f:
            f.write("[modbus]\nenabled = false\nport = 5020\nunit_id = 1\n")
        ns._config_path = tmp_ini
        ns.cfg = dict(ns.DEFAULTS)
        ns.audit_log = lambda *a, **k: None
        ok, err, need_restart = adminops.api_config_save({"modbus_enabled": ["true"]})
        assert ok, err
        assert need_restart is True, "开启 Modbus 未提示重启（监听线程不会自启）"
        # 反向：停用同样要重启（线程不会自停）
        ok, err, need_restart = adminops.api_config_save({"modbus_enabled": ["false"]})
        assert ok, err
        assert need_restart is True, "停用 Modbus 未提示重启（监听线程不会自停）"
    finally:
        ns.cfg = saved
        ns._config_path, ns._config_mtime = saved_path, saved_mtime
        if os.path.exists(tmp_ini):
            os.remove(tmp_ini)
def test_restart_semantics_agree_between_schema_and_reload():
    """schema 的 restart 位与 reload_config_file 的 restart_keys 必须一致。

    【这条要挡的真事故】modbus_enabled 的 schema restart 位曾为 False，
    而 reload_config_file 的 restart_keys 里含它 —— 同一开关，
    面板"保存配置"说热更新、"重新加载配置"说要重启，用户听哪句都会踩坑：
    按前者以为生效了，Modbus 却一直没监听。两处各看各的，测试也不会红。
    """
    import adminops
    src = open(os.path.join(CODE_DIR, "adminops.py"), encoding="utf-8").read()
    m = re.search(r"restart_keys\s*=\s*\{([^}]*)\}", src)
    assert m, "找不到 adminops.restart_keys"
    restart_keys = set(re.findall(r'"([a-z0-9_]+)"', m.group(1)))

    # 监听类配置项：改了就必须重启（socket / 线程只在启动时创建）
    must_restart = {"modbus_enabled", "modbus_port"}
    # 纯数值/限流参数：运行期每次请求现读，改了立即生效，无需重启
    hot_ok = {"modbus_unit_id", "modbus_base_addr", "modbus_max_connections",
              "modbus_max_conn_per_ip", "modbus_rate_limit", "modbus_rate_window"}

    schema = config.CONFIG_SCHEMA
    for key in sorted(must_restart):
        assert schema[key][4] is True, f"{key} 的 schema restart 位应为 True（改后需重启）"
        assert key in restart_keys, f"{key} 不在 adminops.restart_keys 里（重载路径会漏提示）"
    for key in sorted(hot_ok):
        assert schema[key][4] is False, f"{key} 运行期现读，不该提示重启"
        assert key not in restart_keys, f"{key} 不该在 restart_keys 里（会误报需重启）"
