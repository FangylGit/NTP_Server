# -*- coding: utf-8 -*-
"""「NTP 测试」面板 + 时钟偏差死锁修复（v1.2.5）的回归测试。

覆盖：
1. 手动测试地址格式校验（仅 IPv4 / 常规主机名，拒绝 IPv6 与 URL）。
2. ntp_manual_test() 对非法地址直接返回 bad_host，不发起任何查询。
3. 死锁回归核心：_filter_samples / query_upstream_samples 在「本机时钟已漂移 >1s」
   时，使用默认 max_reject_offset（86400s，荒谬值过滤）应保留样本并给出结果，
   而非像旧版那样把 max_accept_offset(1.0s) 当成硬过滤将样本全部剔除 → 永久"同步失败"。
4. 诊断透传：dns_fail / timeout / invalid / kod / reject_offset 等原因码与中文文案。
5. _build_upstream_status() 结构完整，偏差超「可接受偏差」时置 over_accept=True（仅告警）。
6. _apply_manual_test_sync()：clock_source=local 按设计不校时；upstream 模式按偏差步进校时。
7. /api/ntp/test 路由必须注册在 do_POST（与 v1.2.4 拓扑接口 404 同类回归防护）。
"""
import os
import re
import sys
import time
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 将代码目录加入模块搜索路径
import ntp_server as ns  # 导入被测模块
import upstream  # 域模块：符号已从主模块搬到这里
import adminops  # 域模块：符号已从主模块搬到这里
import report  # 域模块：符号已从主模块搬到这里
import storage  # 存储与审计域（P3 拆分后这些符号的真正所有者）
import web  # Web 面板服务器域：do_GET/do_POST 的真正所有者（P3 拆分后）
import config  # 配置加载域：load_config 的真正所有者（P3 拆分后）
import tamper  # 时钟防篡改域：双锚点状态与检测函数的真正所有者（P3 拆分后）


def _reset():
    """重置与 NTP 测试 / 上游同步相关的全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置（含 max_reject_offset=86400.0 / max_accept_offset=1.0）
    ns.cfg["upstream_servers"] = "192.0.2.1"  # 占位上游（不真正联网）
    ns.cfg["clock_source"] = "upstream"  # 时钟来源：上游
    ns._upstream_statuses = {}  # 清空上游状态
    ns._time_offset = 0.0  # 清零补偿偏差
    ns._last_sync = 0.0  # 清空上次同步时刻
    ns._synced = False  # 未同步
    ns._last_sync_attempt = 0.0  # 清空上次同步尝试
    ns._last_sync_ok = False  # 清空上次同步结果
    ns._running = True  # 标记本机运行中


def _fake_sample(offset, delay, stratum=2, root_delay=0.005,
                 root_dispersion=0.007, ref_id="GPS ", leap=0):
    """构造一条仿真采样结果（与 test_sync_countdown 同形）。"""
    return {
        "offset": offset, "delay": delay, "server_time": time.time(),
        "leap": leap, "stratum": stratum, "root_delay": root_delay,
        "root_dispersion": root_dispersion, "ref_id": ref_id, "kod": None,
    }


# ---------- 1. 地址格式校验 ----------

def test_manual_host_re_accepts_ipv4_and_hostname():
    """_MANUAL_HOST_RE 应接受 IPv4 字面量与常规主机名。"""
    assert report._MANUAL_HOST_RE.match("192.168.1.10")
    assert report._MANUAL_HOST_RE.match("ntp.aliyun.com")
    assert report._MANUAL_HOST_RE.match("cn.ntp.org.cn")
    assert report._MANUAL_HOST_RE.match("time.windows.com")


def test_manual_host_re_rejects_url_and_ipv6():
    """拒绝带协议前缀的 URL、IPv6、空串、含空格与非法字符（防止被当作通用探测工具）。"""
    assert not report._MANUAL_HOST_RE.match("http://ntp.aliyun.com")  # URL 带协议
    assert not report._MANUAL_HOST_RE.match("https://192.168.1.1")  # URL
    assert not report._MANUAL_HOST_RE.match("2001:db8::1")  # IPv6
    assert not report._MANUAL_HOST_RE.match("")  # 空串
    assert not report._MANUAL_HOST_RE.match("ntp aliyun")  # 含空格
    assert not report._MANUAL_HOST_RE.match("a/b")  # 含路径分隔符


def test_ntp_manual_test_bad_host_no_query(monkeypatch):
    """非法地址直接返回 bad_host，且不发起任何上游查询（用桩验证未调用）。"""
    _reset()
    calls = {"n": 0}

    def fake_query(server, samples, timeout, reject_offset, diag=None):
        calls["n"] += 1
        return _fake_sample(0.01, 0.02)

    monkeypatch.setattr(upstream, "query_upstream_samples", fake_query)
    r = report.ntp_manual_test("http://ntp.aliyun.com")
    assert r["reason"] == "bad_host", r
    assert r["reachable"] is False and r["ok"] is False
    assert "不支持" in (r["advice"] or "")
    assert calls["n"] == 0, "非法地址不应发起查询"


# ---------- 2. 死锁回归：漂移时钟下默认阈值应保留样本 ----------

def test_filter_samples_keeps_drifted_clock_with_default_reject():
    """死锁回归核心：本机漂移 2s（>旧版 max_accept 1s），使用默认 max_reject_offset(86400)
    应保留样本并返回中位数偏差，而非全部剔除（旧版会把 1s 当硬过滤导致永远校不上）。"""
    samples = [_fake_sample(2.0, 0.02), _fake_sample(2.1, 0.018), _fake_sample(1.95, 0.022)]
    r = upstream._filter_samples(samples, 86400.0)  # 默认荒谬值过滤阈值（极大）
    assert r is not None, "漂移 2s 不应被判为荒谬值"
    assert abs(r["offset"] - 2.0) < 0.2, "中位数应约为 2.0s，实际 %.3f" % r["offset"]


def test_filter_samples_rejects_absurd_with_small_threshold():
    """硬过滤阈值收紧到 1s 时，2s 偏差才应被丢弃（证明阈值语义确实分离）。"""
    samples = [_fake_sample(2.0, 0.02)]
    diag = {}
    r = upstream._filter_samples(samples, 1.0, diag=diag)  # 用 max_reject=1.0 模拟残酷过滤
    assert r is None, "2s > 1s 应被当作荒谬值剔除"
    assert diag.get("reason") == "reject_offset", diag


def test_query_upstream_samples_chain_survives_drift(monkeypatch):
    """整链回归：query_upstream_samples 在漂移 2s 时用默认 max_reject 应返回结果，
    确认 sync_loop 不会因偏差过大而判定"同步失败"。"""
    _reset()
    drift = 2.0  # 本机相对上游慢 2 秒

    def fake_one(server, timeout=3.0, diag=None):
        if diag is not None:
            diag["reason"] = "ok"
            diag["resolved_ip"] = "192.0.2.1"
            diag["dns_ms"] = 12.3
            diag["rtt_ms"] = 25.0
            diag["offset_ms"] = drift * 1000
        return _fake_sample(drift, 0.02)

    monkeypatch.setattr(upstream, "query_upstream", fake_one)
    diag = {}
    res = upstream.query_upstream_samples("192.0.2.1", 3, 3.0, ns.cfg["max_reject_offset"], diag=diag)
    assert res is not None, "漂移场景下整链不应返回 None（否则复现死锁）"
    assert abs(res["offset"] - drift) < 0.2, "测得偏差应约为 2.0s"
    assert diag.get("reason") == "ok" and diag.get("resolved_ip") == "192.0.2.1"


def test_query_upstream_samples_reports_timeout_reason(monkeypatch):
    """链路无响应时应透传 timeout 原因与中文说明（区分"防火墙拦 UDP 123"与"偏差被误判"）。

    说明：真实的 query_upstream 内部已捕获 socket.timeout 并写 reason=timeout 后返回 None；
    本桩模拟该契约（写诊断并返回 None），验证 query_upstream_samples 的聚合层能正确透传。
    """
    _reset()

    def fake_one(server, timeout=3.0, diag=None):
        if diag is not None:
            diag["reason"] = "timeout"
            diag["reason_text"] = upstream._REASON_TEXT["timeout"]
        return None  # 模拟"报文已发出但无响应"

    monkeypatch.setattr(upstream, "query_upstream", fake_one)
    diag = {}
    res = upstream.query_upstream_samples("192.0.2.1", 2, 1.0, 0.0, diag=diag)
    assert res is None
    assert diag.get("reason") == "timeout", diag
    assert "无响应" in (diag.get("reason_text") or ""), diag
    # 逐包明细与计数应反映"全部超时"
    assert diag.get("ok_count") == 0 and diag.get("total_count") == 2, diag


# ---------- 3. ntp_manual_test 正常 / 失败路径 ----------

def test_ntp_manual_test_ok_and_reachable(monkeypatch):
    """正常上游：返回 ok/reachable，偏差与逐包明细齐全，且不受阈值二次掩盖。"""
    _reset()

    def fake_query(server, samples, timeout, reject_offset, diag=None):
        if diag is None:
            diag = {}
        diag["reason"] = "ok"
        diag["resolved_ip"] = "203.107.6.88"
        diag["dns_ms"] = 9.1
        diag["ok_count"] = 3
        diag["total_count"] = 3
        diag["samples_detail"] = [
            {"index": i + 1, "ok": True, "reason": "ok", "reason_text": "正常",
             "offset_ms": 2045.0, "rtt_ms": 23.0} for i in range(3)
        ]
        return _fake_sample(2.045, 0.023)  # 漂移 2s，但因 reject_offset=0 始终如实上报

    monkeypatch.setattr(upstream, "query_upstream_samples", fake_query)
    r = report.ntp_manual_test("ntp.aliyun.com")
    assert r["ok"] is True and r["reachable"] is True
    assert abs(r["offset_ms"] - 2045.0) < 1.0, r
    assert r["resolved_ip"] == "203.107.6.88"
    assert r["response_count"] == 3 and r["total_count"] == 3
    assert len(r["samples_detail"]) == 3
    # 偏差超过可接受偏差 → 仅告警，不把 ok 翻成失败
    assert r["reason"] == "ok"
    assert "超过" in (r["advice"] or ""), "偏差超阈值应给出告警级建议而非失败"


def test_ntp_manual_test_dns_fail_advice(monkeypatch):
    """域名解析失败 → reason=dns_fail，并建议改用 IP 直连复测。"""
    _reset()

    def fake_query(server, samples, timeout, reject_offset, diag=None):
        if diag is None:
            diag = {}
        diag["reason"] = "dns_fail"
        diag["reason_text"] = upstream._REASON_TEXT["dns_fail"]
        diag["ok_count"] = 0
        diag["total_count"] = 3
        diag["samples_detail"] = [
            {"index": i + 1, "ok": False, "reason": "dns_fail",
             "reason_text": upstream._REASON_TEXT["dns_fail"], "offset_ms": None, "rtt_ms": None}
            for i in range(3)
        ]
        return None

    monkeypatch.setattr(upstream, "query_upstream_samples", fake_query)
    r = report.ntp_manual_test("nonexistent.invalid")
    assert r["ok"] is False and r["reachable"] is False
    assert r["reason"] == "dns_fail"
    assert "解析" in (r["advice"] or ""), r


def test_ntp_manual_test_clamps_inputs(monkeypatch):
    """端口/采样数/超时应被钳制到合法范围。"""
    _reset()
    captured = {}

    def fake_query(server, samples, timeout, reject_offset, diag=None):
        captured["samples"] = samples
        captured["timeout"] = timeout
        return _fake_sample(0.01, 0.02)

    monkeypatch.setattr(upstream, "query_upstream_samples", fake_query)
    # 非法端口 99999 → 钳到 65535；samples 99 → 钳到 10；timeout -5 → 钳到 1
    report.ntp_manual_test("192.0.2.1", port=99999, samples=99, timeout=-5)
    assert captured["samples"] == 10, captured
    assert captured["timeout"] == 1.0, captured


# ---------- 4. _build_upstream_status 结构 ----------

def test_build_upstream_status_structure():
    """_build_upstream_status 应返回完整字段，且偏差超「可接受偏差」时置 over_accept。"""
    _reset()
    ts = time.time()
    diag = {"reason": "ok", "resolved_ip": "203.107.6.88", "ok_count": 3,
            "total_count": 3, "samples_detail": []}
    res = _fake_sample(2.0, 0.02)  # 漂移 2s > max_accept 1s
    st = ns._build_upstream_status("ntp.aliyun.com", res, diag, ts, 1.0)
    for key in ("ok", "offset_ms", "delay_ms", "stratum", "reason", "reason_text",
                "resolved_ip", "ok_count", "total_count", "over_accept"):
        assert key in st, "缺少字段 %s" % key
    assert st["over_accept"] is True, "漂移 2s > 1s 应仅告警置 over_accept"
    # 失败分支：res=None 时取诊断原因
    st2 = ns._build_upstream_status("x", None, {"reason": "timeout",
                                                "reason_text": "无响应"}, ts, 1.0)
    assert st2["ok"] is False and st2["reason"] == "timeout"


# ---------- 5. _apply_manual_test_sync 校时路径 ----------

def test_apply_manual_sync_local_no_correct():
    """clock_source=local 时按设计不校正本机时钟。"""
    _reset()
    ns.cfg["clock_source"] = "local"
    res = _fake_sample(2.0, 0.02)
    before = ns._time_offset
    out = report._apply_manual_test_sync("192.0.2.1", res, {}, "1.2.3.4")
    assert out["ok"] is False
    assert "local" in out["message"], out
    assert ns._time_offset == before, "local 模式不应改动 _time_offset"


def test_apply_manual_sync_step(monkeypatch):
    """upstream 模式且偏差超步进阈值 → 调用 step_system_clock 并刷新面板状态。"""
    _reset()
    ns.cfg["clock_source"] = "upstream"
    ns.cfg["clock_step_threshold"] = 0.5  # 2s > 0.5 → 步进
    applied = {"called": False}

    def fake_step(offset):
        applied["called"] = True
        applied["offset"] = offset
        return True

    monkeypatch.setattr(upstream, "step_system_clock", fake_step)
    monkeypatch.setattr(upstream, "slew_stop", lambda: None)
    monkeypatch.setattr(tamper, "reset_tamper_anchor", lambda: None)  # 不重锚（归时钟防篡改域）
    monkeypatch.setattr(storage, "record_offset_history", lambda *a, **k: None)
    monkeypatch.setattr(ns, "audit_log", lambda *a, **k: None)

    res = _fake_sample(2.0, 0.02)
    out = report._apply_manual_test_sync("192.0.2.1", res, {"reason": "ok"}, "1.2.3.4")
    assert out["ok"] is True and out["method"] == "step", out
    assert applied["called"] is True and abs(applied["offset"] - 2.0) < 1e-9
    # 面板状态应被刷新
    assert ns._synced is True and ns._last_sync_ok is True
    assert ns._time_offset == 0.0, "步进后补偿偏差应归零"
    assert ns._upstream_statuses.get("192.0.2.1", {}).get("ok") is True


def test_apply_manual_sync_rejects_absurd(monkeypatch):
    """偏差超过 max_reject_offset 安全护栏时，不应执行校时（防误校到垃圾时间）。"""
    _reset()
    ns.cfg["clock_source"] = "upstream"
    ns.cfg["max_reject_offset"] = 86400.0
    stepped = {"called": False}
    monkeypatch.setattr(upstream, "step_system_clock", lambda o: stepped.__setitem__("called", True))
    # 偏移 1e6 秒（约 11.5 天）远超护栏，应为荒谬值
    res = _fake_sample(1e6, 0.02)
    out = report._apply_manual_test_sync("192.0.2.1", res, {"reason": "ok"}, "1.2.3.4")
    assert out["ok"] is False
    assert stepped["called"] is False, "超过护栏不应步进"


# ---------- 6. 路由注册回归防护 ----------

def test_ntp_test_route_in_do_post():
    """/api/ntp/test 必须注册在 do_POST，且不在 do_GET（与 v1.2.4 拓扑路由 404 同类回归）。"""
    import inspect  # 局部导入，仅本测试需要
    src = inspect.getsource(web)  # 取 Web 域源码文本（do_GET/do_POST 现位于 web.py 的 Handler 类）

    def _method_span(name):  # 定义辅助：计算某个 HTTP 方法处理器的源码区间
        # 只匹配到 "(self" 为止：下沉的分发方法签名是 `(self, p)` 且带返回注解，
        # 写死 "(self):" 会 ValueError
        start = src.index("def %s(self" % name)  # 方法定义起始行
        rest = src[start + 1:]
        nxt = rest.find("\n    def ")
        end = len(src) if nxt == -1 else start + 1 + nxt
        return src[start:end]

    get_body = _method_span("do_GET")
    post_body = _method_span("do_POST")
    # 路由分发已按鉴权层级下沉到 _get_* / _post_* 子方法（目的：消灭巨型入口方法）。
    # 本用例断言的是"归 GET 链还是 POST 链"，所以范围必须跟着**整条链**走，
    # 只扫入口方法体会被重构误伤成假红。
    get_body += "".join(_method_span(m) for m in re.findall(r"\n    def (_get_\w+)\(", src))
    post_body += "".join(_method_span(m) for m in re.findall(r"\n    def (_post_\w+)\(", src))
    marker = 'if p.path == "/api/ntp/test":'
    assert marker in post_body, "/api/ntp/test 路由必须位于 do_POST"
    assert marker not in get_body, "/api/ntp/test 路由不应位于 do_GET"


# ---------- 7. 配置项 max_reject_offset 的加载 / 持久化锚点 ----------

def test_max_reject_offset_in_schema_and_fields():
    """max_reject_offset 必须进入保存 schema（_CONFIG_SCHEMA，面板保存能持久化）与
    加载字段表（CONFIG_FIELDS，启动/热重载能读回），否则面板填了也不生效。
    P3 收口后两者同源于 config.py，本测试守住"新增键两边都要登记"。"""
    assert "max_reject_offset" in adminops._CONFIG_SCHEMA, "max_reject_offset 未加入 _CONFIG_SCHEMA，保存不持久化"
    # 加载字段表（load_config 的单一数据源）必须含该键，且 server 与 sync 段都能读回
    load_entries = [f for f in config.CONFIG_FIELDS if f[0] == "max_reject_offset"]
    assert load_entries, "config.CONFIG_FIELDS 未包含 max_reject_offset（加载读不回）"
    sections = {f[1] for f in load_entries}
    assert "server" in sections and "sync" in sections, \
        "max_reject_offset 的加载字段表未同时覆盖 server 与 sync 段（历史兼容缺失）"


def test_load_config_reads_max_reject_offset(tmp_path):
    """load_config 应从 [sync] 段读回 max_reject_offset（手工改小到 1.0 仍能被识别）。"""
    import configparser as _cp
    cfg_text = ("[server]\nntp_port = 123\n"
                "[sync]\nmax_reject_offset = 1.0\nmax_accept_offset = 0.5\n")
    p = tmp_path / "config.ini"
    p.write_text(cfg_text, encoding="utf-8")
    saved_cfg = ns.cfg
    saved_path = ns._config_path
    try:
        config.load_config(str(p))
        assert abs(ns.cfg.get("max_reject_offset") - 1.0) < 1e-9, ns.cfg.get("max_reject_offset")
        assert abs(ns.cfg.get("max_accept_offset") - 0.5) < 1e-9, ns.cfg.get("max_accept_offset")
    finally:
        ns.cfg = saved_cfg
        ns._config_path = saved_path


def test_config_page_anchors_present():
    """配置页 HTML 必须含 cfgMaxRejectOffset 输入框，且保存请求携带 max_reject_offset
    （防止"显示但不保存"的半吊子实现，v1.2.5 初版曾漏掉这一环）。"""
    src = _panel_src()  # 前端已抽离为 frontend/dashboard.html，直接读源文件
    assert 'id="cfgMaxRejectOffset"' in src, "配置页缺少 cfgMaxRejectOffset 输入框"
    assert "max_reject_offset: $('cfgMaxRejectOffset').value" in src, "保存请求未携带 max_reject_offset"


# ==================== 网络结构：图形化拓扑（v1.2.5 前端）====================

def _panel_src():
    """取得面板页（01_系统源码/frontend/dashboard.html）的源码文本。

    变更说明：前端原先内嵌在 ntp_server.py 的字符串里，故本函数原用
    inspect.getsource(ns) 取服务端源码。前端抽离为 frontend/*.html 真实文件后，
    改为直接读源文件 —— 断言的正是浏览器实际会收到的内容，不再经过
    Python 字符串字面量这一层。
    """
    import os
    """取得面板页的最终文本（浏览器真正收到的那份）。

    演进三次：早先前端内嵌在 ntp_server.py 里，故本函数原用 inspect.getsource(ns)
    取服务端源码；前端抽离为 frontend/*.html 后改为直接读文件；现在「系统配置」等
    面板按二级分组拆到了 frontend/parts/ 下，**必须展开 @include 才能得到完整页面**
    —— 直接读 dashboard.html 只会看到一行包含指令，本文件里所有"元素/锚点必须存在"
    的断言都会失去意义（看着绿，其实没在查）。
    解析器与 tools/embed_frontend.py 共用同一份，确保测的就是交付产物。
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(root, "tools"))  # tools 目录加入导入路径
    from frontend_parts import read_page  # @include 解析器（构建/门禁/测试同一份）
    return read_page("dashboard.html")


def test_graph_topology_containers_present():
    """图形化拓扑必须提供画布、连线层与三层节点容器，缺任一都会让拓扑图无法渲染。"""
    src = _panel_src()
    for eid in ("topoGraphView", "topoListView", "topoSegGraph", "topoSegList",
                "topoMeta", "topoGraph", "topoLinks",
                "topoUpNodes", "topoSelfNodes", "topoCliNodes",
                "topoUpCount", "topoCliCount"):
        assert 'id="%s"' % eid in src, "缺少图形拓扑容器 #%s" % eid
    # 列表视图的三个容器必须保留（视图切换依赖其存在）
    for eid in ("topoUpstreams", "topoSelf", "topoClients"):
        assert 'id="%s"' % eid in src, "缺少列表视图容器 #%s" % eid


def test_graph_topology_js_functions_defined():
    """图形拓扑所需的前端函数必须全部定义：视图切换、节点渲染、连线绘制、事件绑定。

    注：v1.2.12 起备注编辑已移出「网络结构」页（收敛到「客户端管理」），
    因此 bindTopoNotes() 不再是本页的必备函数，改由 test_client_mgmt_note_single_entry
    反过来断言"本页不得再出现备注编辑入口"。
    """
    src = _panel_src()
    for fn in ("function setTopoView(", "function initTopoView(", "function renderTopoGraph(",
               "function drawTopoLinks(", "function topoLinkPath(", "function scheduleDrawTopoLinks(",
               "function handleTopoResize(", "function bindTopoCtxMenu(",
               "function topoUpState(", "function topoSelfState(", "function kvHtml("):
        assert fn in src, "缺少前端函数 %s" % fn


def test_topo_view_toggle_and_persistence():
    """视图切换要同时更新两个容器的 display，并记忆到 localStorage（刷新后保持）。"""
    src = _panel_src()
    assert "localStorage.setItem('ntpTopoView'" in src, "视图选择未持久化"
    assert "localStorage.getItem('ntpTopoView')" in src, "启动时未读取已保存的视图"
    # 启动时必须调用 initTopoView()，否则保存的"列表"偏好不会生效
    assert "initTopoView();" in src, "启动流程未调用 initTopoView()"


def test_topo_links_drawn_only_when_graph_visible():
    """连线坐标依赖 getBoundingClientRect：面板隐藏（display:none）时尺寸为 0，
    必须跳过绘制，否则会画出一堆 (0,0) 连线。切回图形视图时需重新绘制。"""
    src = _panel_src()
    assert "if(gb.width < 20 || gb.height < 20){ return; }" in src, "未做不可见时的保护"
    assert "if(_topoView !== 'graph'){ return; }" in src, "列表视图下不应计算连线"


def test_client_mgmt_note_single_entry():
    """v1.2.12：设备备注/访问控制的编辑入口必须**唯一**，只存在于「客户端管理」页。

    为什么把这条钉成测试：
      「网络结构」页每 2 秒重建一次 DOM，曾经因为那里放了一个备注输入框，导致
      "一输入就失焦"的顽固缺陷（靠"编辑中跳过本轮刷新"打补丁才压住）。现在把设备
      编辑统一收敛到「客户端管理」页 —— 该页刻意不参与轮询，从根上消除了失焦问题，
      同时避免"两个页面都能改同一份设备信息"造成的数据不一致。
    因此本测试反过来断言：网络结构页里不得再出现备注输入框与备注绑定函数，
    而客户端管理页必须具备设备备注与访问控制能力，并且不得被轮询。
    """
    src = _panel_src()
    import re
    # 1) 网络结构页不得再有设备编辑入口。
    # 断言的是"代码里不再出现调用/定义"（正则），不是"文本里不出现这几个字"——
    # 注释里说明"该函数已被删除"是合理的，不应把注释也判成违规。
    assert "classList.contains('topo-note-input')" not in src, \
        "网络结构页仍在做备注焦点保护 —— 说明备注输入框又回到了这个会轮询重绘的页面"
    assert re.search(r"bindTopoNotes\s*\(", src) is None, "网络结构页仍存在备注绑定函数的调用/定义"
    assert re.search(r"class=[\"'][^\"']*topo-note-input", src) is None, \
        "网络结构页仍存在备注输入框"
    # 2) 客户端管理页必须具备设备台账的编辑能力
    assert 'id="dvRows"' in src, "客户端管理页缺少「纯授时设备」表体"
    assert "function dvSaveNote(" in src, "缺少设备备注保存函数"
    assert "function dvSetAcl(" in src, "缺少设备访问控制设置函数"
    assert "function dvExportCsv(" in src, "缺少台账导出函数"
    # 3) 该页不得被 2 秒轮询（否则输入框照样会失焦）
    assert "if(tab === 'managed-clients'){ loadManagedClients(); }" in src, "切页时未加载"
    poll = re.findall(r"setInterval\([^;]{0,200}", src)
    for p in poll:
        assert "loadManagedClients" not in p, "客户端管理页被纳入定时轮询，会导致输入框失焦"


def test_topo_status_badge_not_escaped():
    """「运行状态」的值是 HTML 徽章，用 kv() 会把 <span> 转义成可见文本
    （历史缺陷：页面上直接显示 `<span class="badge ok">运行中</span>`）。"""
    src = _panel_src()
    assert "kvHtml('运行状态', running)" in src, "运行状态应使用 kvHtml"
    assert "kv('运行状态', running)" not in src, "运行状态仍在使用会转义的 kv()"


def test_topo_binders_shared_by_both_views():
    """右键菜单「立即请求」的绑定逻辑应被图形/列表两种视图复用，避免两处逻辑各自漂移。
    各出现 2 次：一次在图形视图（变量 upBox），一次在列表视图（变量 box）。

    注：备注绑定（bindTopoNotes）已随"备注编辑移出本页"一并删除，不再参与本断言 ——
    见 test_client_mgmt_note_single_entry。
    """
    import re
    src = _panel_src()
    ctx_calls = re.findall(r"bindTopoCtxMenu\(\s*(\w+)\s*\);", src)
    assert len(ctx_calls) >= 2, "右键菜单绑定未被两种视图共用：%r" % ctx_calls
    assert len(set(ctx_calls)) >= 2, "右键菜单绑定应分别作用于图形与列表两套容器：%r" % ctx_calls

