# -*- coding: utf-8 -*-
"""「保存配置 → Failed to fetch」现场故障的回归测试（2026-10-04）。

现场故障链（1.6.0 / 1.6.1 均中招）
----------------------------------
1. 现场 config.ini 带 **UTF-8 BOM**（记事本「UTF-8」保存的默认形态）；
2. 服务启动读法走 ini_util.read_ini（utf-8-sig 剥 BOM）→ 一切正常；
3. 面板「保存配置」时 api_config_save 手抄了 cp.read(encoding="utf-8")
   （**没剥 BOM**，违反 ini_util"单一数据源"的约定）→
   configparser 抛 MissingSectionHeaderError('\\ufeff[server]')；
4. do_POST 当年无顶层兜底 → 未捕获异常 → 连接被**无响应关闭** →
   浏览器只看到 "TypeError: Failed to fetch"，真因仅存在于服务端日志。

本文件锁住三层修复：
  ① 根因：保存读法统一走 ini_util（BOM 配置保存成功，且写回自愈去 BOM）；
  ② 设防：config.ini 读/写任何异常都回显明确错误，而不是抛出；
  ③ 兜底：Handler.handle_one_request 顶层守卫 —— 任何路由未捕获异常
     回 500 JSON + ERROR 日志，不再把连接掐成 Failed to fetch。
"""
import io
import sys
import os

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 01_系统源码/

import ntp_server as ns  # noqa: E402
import adminops  # noqa: E402
import web  # noqa: E402


@pytest.fixture()
def bom_cfg(tmp_path):
    """生效配置指向一个**带 UTF-8 BOM** 的临时 config.ini（现场形态）。"""
    saved_cfg, saved_path, saved_mtime = ns.cfg, ns._config_path, ns._config_mtime
    ns.cfg = dict(ns.DEFAULTS)
    ns._config_path = str(tmp_path / "config.ini")
    body = "[snmp]\nenabled = false\nport = 161\n\n[report]\npush_enabled = false\n"
    with open(ns._config_path, "wb") as f:
        f.write(b"\xef\xbb\xbf" + body.encode("utf-8"))  # BOM + 正文（记事本默认形态）
    try:
        yield tmp_path
    finally:
        ns.cfg, ns._config_path, ns._config_mtime = saved_cfg, saved_path, saved_mtime


def test_save_on_bom_config_succeeds(bom_cfg):
    """①② BOM 配置保存必须成功：读法走 ini_util 剥 BOM，写回自愈去掉 BOM。"""
    raw_before = open(ns._config_path, "rb").read()
    assert raw_before.startswith(b"\xef\xbb\xbf"), "夹具应构造出带 BOM 的配置"
    ok, err, _ = adminops.api_config_save(
        {"snmp_enabled": ["true"], "snmp_port": ["2161"]}, client_ip="127.0.0.1")
    assert ok, "带 BOM 的 config.ini 保存失败（现场 Failed to fetch 的根因）：%s" % err
    assert ns.cfg["snmp_port"] == 2161
    # 写回自愈：新文件不再带 BOM（后续工具按 utf-8 读也不会再炸）
    raw_after = open(ns._config_path, "rb").read()
    assert not raw_after.startswith(b"\xef\xbb\xbf"), "写回未剥离 BOM，隐患仍在"
    assert b"port = 2161" in raw_after


def test_save_on_undecodable_config_gives_clear_error(bom_cfg):
    """② 配置被改坏（无法按文本解析）时回显明确错误，绝不抛异常掐断连接。"""
    with open(ns._config_path, "wb") as f:
        f.write(b"\xff\xfe\x00w\x00e\x00i\x00r\x00d")  # 非法 UTF-8 / 结构损坏
    ok, err, _ = adminops.api_config_save({"snmp_port": ["2161"]}, client_ip="127.0.0.1")
    assert ok is False, "损坏配置不该静默保存成功"
    assert "写入 config.ini 失败" in err, "错误信息应可定位：%r" % err


def test_unhandled_route_exception_returns_500_not_reset(caplog):
    """③ 路由内未捕获异常必须回 500 JSON（面板可诊断），而不是无响应关闭连接。"""
    class Boom(web.Handler):
        def do_POST(self):  # 模拟任意路由里逃逸的未捕获异常
            raise RuntimeError("boom-for-test")

    h = Boom.__new__(Boom)  # 跳过 __init__（不真开 socket），只喂最小属性
    h.rfile = io.BytesIO(b"POST /api/whatever HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
    h.wfile = io.BytesIO()
    h.client_address = ("127.0.0.1", 51000)
    h.handle_one_request()  # 不应抛出 —— 抛出即连接被掐断（历史缺陷复现）
    out = h.wfile.getvalue()
    assert b" 500 " in out.split(b"\r\n")[0], "未捕获异常未回 500：%r" % out[:120]
    assert b"internal_error" in out, "500 响应应带可诊断的错误标识"
    assert any("boom-for-test" in rec.getMessage() or rec.exc_info
               for rec in caplog.records), "异常堆栈必须进服务端日志（现场排障的唯一线索）"
