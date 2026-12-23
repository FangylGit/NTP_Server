# -*- coding: utf-8 -*-
"""扩展配置项的面板可配置性守卫（v1.2.15 新增）。

【本文件要挡住的失效模式】
面板配置页原本是「HTML 输入框 + loadConfig 回填 + saveConfig 收集」**三处硬编码**。
新增一个配置项却只注册了后端 schema、忘了加 UI（或只加了两处），后果是：
  面板上**根本看不到这一项**（或改了保存不生效），而后端一切正常、测试全绿，
  现场表现是"文档里写着能配，界面上找不到" —— 只能靠人肉比对，极易漏。
本文件把它变成机械校验：
  「后端动态清单 ∪ 前端手写表单的键」必须**完全等于** CONFIG_SCHEMA 全集。
任何人以后新增配置项却不给 UI，这条测试立刻变红并直接点名缺哪个键。
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import adminops  # noqa: E402  运维域（扩展配置清单 / 配置读写）
import config  # noqa: E402  配置域（CONFIG_FIELDS / CONFIG_SCHEMA 单一数据源）
import ntp_server as ns  # noqa: E402  主模块

CODE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHBOARD = os.path.join(CODE_DIR, "frontend", "dashboard.html")


def _panel_src():
    """取得面板页的最终文本（浏览器真正收到的那份）。

    演进三次：早先前端内嵌在 ntp_server.py 里，用 inspect.getsource 取；后来抽为
    frontend/dashboard.html 真实文件，直接读文件；现在「系统配置」等面板又按二级
    分组拆到 frontend/parts/ 下，**必须展开 @include 才能拿到完整页面** —— 否则
    本测试会在配置项其实齐全的情况下误报缺UI，或者更糟：真的删了某个输入框却查不到。
    这里刻意与 tools/embed_frontend.py 共用同一个解析器，保证"测的就是交付的"。
    """
    sys.path.insert(0, os.path.join(CODE_DIR, "tools"))  # tools 目录加入导入路径
    from frontend_parts import read_page  # @include 解析器（构建/门禁/测试同一份）
    return read_page("dashboard.html")

# 从 saveConfig() 的请求体映射里解析"手写表单提交了哪些键"：
#   形如  alarm_smtp_host: $('cfgSmtpHost').value,
# 为什么取**保存侧**而不是回填侧（loadConfig 里的 `d.xxx`）：
#   回填写法五花八门（`d.x || ''` / `String(d.x !== false)` / 口令字段干脆不回显），
#   而保存侧是一一对应的 `键: 控件`，既准确又能覆盖口令字段。
#   判定标准也应该以保存侧为准 —— 回填了但没提交，用户改了照样不生效，等于没 UI。
# 第二种形态（列表/动态行类控件，如"上游 NTP 服务器每行一个"）：
#   形如  upstream_servers: collectUpstreamList('cfgUpstreamList'),
#   值经收集函数从容器读出，证据形态是"保存侧引用了某个 cfg* 控件"——
#   与第一种同源（都指向真实存在的控件），故一并采信。
_UI_RE = re.compile(
    r"""([a-z0-9_]+)\s*:\s*"""
    r"""(?:"""
    r"""\$\(['"]cfg[A-Za-z0-9_]+['"]\)\.value"""      # 标量控件：key: $('cfgX').value
    r"""|"""
    r"""[A-Za-z0-9_]+\(\s*\$\(['"]cfg[A-Za-z0-9_]+['"]\)\s*\)"""  # 列表/动态行：key: collectX($('cfgX'))
    r""")"""
)


def _extended_keys():
    """后端"扩展配置"清单里登记的全部 cfg 键。"""
    keys = []
    for _section, _title, fields in adminops._EXTENDED_CONFIG_GROUPS:
        keys.extend(k for k, _label, _hint in fields)
    return keys


def _handwritten_keys():
    """从 dashboard.html 里解析出"手写表单"覆盖的 cfg 键。

    直接解析真实页面（而不是维护一份手抄清单）：手抄清单会随页面演进而过期，
    那正是本测试想要消除的失效模式。
    """
    html = _panel_src()
    return set(_UI_RE.findall(html))


def test_every_schema_key_has_a_panel_ui():
    """CONFIG_SCHEMA 的每一项都必须能在面板上配置（手写表单或动态清单）。"""
    schema_keys = set(config.CONFIG_SCHEMA)
    covered = set(_extended_keys()) | _handwritten_keys()
    missing = sorted(schema_keys - covered)
    assert not missing, (
        "以下配置项在面板上无法配置（既不在 dashboard.html 手写表单里，"
        "也不在 adminops._EXTENDED_CONFIG_GROUPS 动态清单里）：\n  " + "\n  ".join(missing)
        + "\n修复：补进 adminops._EXTENDED_CONFIG_GROUPS（推荐），或在 dashboard.html 手写表单"
    )


def test_extended_and_handwritten_do_not_overlap():
    """同一个键不能既手写又动态渲染 —— 否则面板出现两个同名控件，保存时互相覆盖。"""
    dup = sorted(set(_extended_keys()) & _handwritten_keys())
    assert not dup, "以下键在面板上被重复渲染（手写 + 动态）：\n  " + "\n  ".join(dup)


def test_extended_keys_all_exist_in_schema():
    """动态清单里的键必须都在 CONFIG_SCHEMA 里（否则渲染出控件却保存不了）。"""
    bad = sorted(set(_extended_keys()) - set(config.CONFIG_SCHEMA))
    assert not bad, "动态清单里的这些键不在 CONFIG_SCHEMA 中（拼写错误或已移除）：\n  " + "\n  ".join(bad)


def test_extended_keys_are_unique():
    keys = _extended_keys()
    dup = sorted({k for k in keys if keys.count(k) > 1})
    assert not dup, "动态清单里有重复键：%s" % dup


def test_every_extended_key_is_loadable_from_ini():
    """动态清单里的键也必须在 CONFIG_FIELDS 里（否则 config.ini 里的值加载不进来）。"""
    loadable = {(cfg_key, sec, ini) for cfg_key, sec, ini, _t in config.CONFIG_FIELDS}
    missing = []
    for key in _extended_keys():
        cfg_key, sec, ini, _t, _r = config.CONFIG_SCHEMA[key]
        if (cfg_key, sec, ini) not in loadable:
            missing.append(key)
    assert not missing, "以下键只在保存 schema 里、不在加载字段里，config.ini 里改了也不生效：\n  " \
        + "\n  ".join(sorted(missing))


def test_groups_have_titles_and_labels():
    """分组必须有标题、每项必须有独立标签（不能直接拿键名当标签糊弄）。"""
    for section, title, fields in adminops._EXTENDED_CONFIG_GROUPS:
        assert section and section.isascii(), "分组段名应为 ascii 段名：%r" % section
        assert title and any("\u4e00" <= ch <= "\u9fff" for ch in title), \
            "分组 %s 缺少中文标题" % section
        assert fields, "分组 %s 没有任何字段" % section
        for key, label, _hint in fields:
            # 标签用中文描述；个别纯技术名（sysName / APP-NAME）允许无中文，但绝不能等于键名
            assert label and label != key, "字段 %s 的标签不能直接沿用键名" % key


def test_enum_options_are_subset_of_schema_and_wellformed():
    """下拉选项必须是有意义的候选项，且键都在动态清单里。"""
    ext = set(_extended_keys())
    for key, opts in adminops._EXTENDED_CONFIG_OPTIONS.items():
        assert key in ext, "为 %s 配了下拉选项，但它不在动态清单里" % key
        assert len(opts) >= 2, "%s 的下拉选项少于 2 个" % key
        assert len(set(opts)) == len(opts), "%s 的下拉选项有重复" % key
        assert all(isinstance(o, str) and o for o in opts), "%s 存在空选项" % key
    # 布尔字段不该配下拉选项（前端已有 启用/停用 专门处理）
    for key in adminops._EXTENDED_CONFIG_OPTIONS:
        assert config.CONFIG_SCHEMA[key][3] != "bool", "%s 是布尔字段，无需自定义下拉" % key


def test_api_config_schema_shape_and_values():
    """接口结构：分组/字段/类型齐备，值来自当前运行配置。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["snmp_port"] = 1161
    ns.cfg["syslog_enabled"] = True
    res = adminops.api_config_schema()
    assert res["ok"] is True
    assert len(res["groups"]) == len(adminops._EXTENDED_CONFIG_GROUPS)
    flat = {}
    for g in res["groups"]:
        assert g["title"] and g["section"]
        for f in g["fields"]:
            flat[f["key"]] = f
            assert f["type"] in ("bool", "int", "float", "str")
    assert flat["snmp_port"]["value"] == 1161
    assert flat["snmp_port"]["type"] == "int"
    assert flat["syslog_enabled"]["value"] is True
    assert flat["syslog_enabled"]["type"] == "bool"
    # restart 标记必须如实反映"改完要不要重启"（监听 socket 类必须为 True）
    assert flat["ntp_ipv6_enabled"]["restart"] is True
    assert flat["ntp_multicast_enabled"]["restart"] is True
    assert flat["report_push_enabled"]["restart"] is False
    assert flat["syslog_enabled"]["restart"] is False
    # 说明文字要能指导使用
    assert flat["refclock_port"]["hint"]
    # 枚举型字段必须带下拉选项
    assert flat["ntp_acl_mode"]["options"] == ["off", "deny", "allow"]
    assert flat["syslog_proto"]["options"] == ["udp", "tcp"]
    assert "options" not in flat["snmp_port"]


def test_api_config_schema_masks_secrets():
    """口令类字段必须脱敏（空串 + secret 标记），否则等于把 SMTP 口令发到浏览器。"""
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["report_smtp_password"] = "super-secret-pw"
    res = adminops.api_config_schema()
    flat = {f["key"]: f for g in res["groups"] for f in g["fields"]}
    assert flat["report_smtp_password"]["value"] == ""
    assert flat["report_smtp_password"]["secret"] is True
    # 非口令字段照常回显
    assert flat["report_smtp_host"]["secret"] is False


# ---------------------------------------------------------------- 保存链路往返
@pytest.fixture()
def tmp_cfg(tmp_path):
    """把生效配置指向临时文件，用完还原（绝不碰工程里的正式 config.ini）。"""
    saved_cfg = ns.cfg
    saved_path = ns._config_path
    saved_mtime = ns._config_mtime
    ns.cfg = dict(ns.DEFAULTS)
    ns._config_path = str(tmp_path / "config.ini")
    with open(ns._config_path, "w", encoding="utf-8") as f:
        f.write("[snmp]\nenabled = false\nport = 161\n\n[report]\npush_enabled = false\n")
    try:
        yield tmp_path
    finally:
        ns.cfg = saved_cfg
        ns._config_path = saved_path
        ns._config_mtime = saved_mtime


def test_extended_fields_roundtrip_through_save(tmp_cfg):
    """扩展字段经保存链路必须真的写进 config.ini 并热更新内存配置。"""
    params = {
        "snmp_enabled": ["true"], "snmp_port": ["2161"], "snmp_community": ["s3cret"],
        "syslog_enabled": ["true"], "syslog_server": ["10.0.0.20:514"],
        "report_push_enabled": ["true"], "report_push_time": ["23:45"],
        "ntp_ipv6_enabled": ["true"], "ntp_multicast_interval_s": ["15.0"],
    }
    ok, err, need_restart = adminops.api_config_save(params, client_ip="127.0.0.1")
    assert ok, err
    assert ns.cfg["snmp_enabled"] is True
    assert ns.cfg["snmp_port"] == 2161
    assert ns.cfg["syslog_server"] == "10.0.0.20:514"
    assert ns.cfg["report_push_time"] == "23:45"
    assert ns.cfg["ntp_multicast_interval_s"] == 15.0
    # IPv6/多播改动必须提示重启（监听 socket 只在启动时创建）
    assert need_restart is True

    from configparser import ConfigParser
    cp = ConfigParser(interpolation=None)
    cp.read(ns._config_path, encoding="utf-8")
    assert cp.get("snmp", "port") == "2161"
    assert cp.getboolean("snmp", "enabled") is True
    assert cp.get("syslog", "server") == "10.0.0.20:514"
    assert cp.getboolean("report", "push_enabled") is True
    assert cp.get("report", "time") == "23:45"
    assert cp.getboolean("ntp", "ipv6_enabled") is True
    assert cp.getfloat("ntp", "multicast_interval_s") == 15.0


def test_empty_secret_keeps_existing_password(tmp_cfg):
    """口令字段留空必须"不修改"，否则面板保存一次就会把已配好的口令清掉。"""
    params = {"report_smtp_host": ["smtp.example.com"],
              "report_smtp_password": ["pw-1"], "report_smtp_to": ["ops@example.com"]}
    ok, err, _ = adminops.api_config_save(params)
    assert ok, err
    assert ns.cfg["report_smtp_password"] == "pw-1"
    # 再保存一次，口令项留空
    ok2, err2, _ = adminops.api_config_save(
        {"report_smtp_host": ["smtp2.example.com"], "report_smtp_password": [""]})
    assert ok2, err2
    assert ns.cfg["report_smtp_password"] == "pw-1", "留空保存把口令清掉了"
    assert ns.cfg["report_smtp_host"] == "smtp2.example.com"


def test_bad_numeric_value_gives_clear_error(tmp_cfg):
    """数值填错要给出能定位的错误信息，而不是静默丢弃这一项。"""
    ok, err, _ = adminops.api_config_save({"snmp_port": ["not-a-number"]})
    assert ok is False
    assert "snmp_port" in err
