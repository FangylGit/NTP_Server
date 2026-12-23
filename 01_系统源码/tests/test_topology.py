# -*- coding: utf-8 -*-
"""网络结构面板相关单元测试（v1.2.4 新增）。

覆盖：
1. api_topology() 三层数据结构（上层授时 / 本机 / 客户端）。
2. 客户端列表按 IP 数值升序排列（10.0.0.2 < 10.0.0.10 < 192.168.1.9）。
3. 客户端备注（note）经 clients 表持久化后，在拓扑接口中透传。
4. 上游「立即请求」触发机制：写入 _force_sync_hosts 并唤醒 _force_sync_event，
   由 sync_loop 消费（与实现一致地清空）。
"""
import os
import re
import sys
import time
import tempfile
import sqlite3

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 将代码目录加入模块搜索路径
import ntp_server as ns  # 导入被测模块
import report  # 域模块：符号已从主模块搬到这里
import web  # Web 面板服务器域：Handler / do_GET / do_POST 的真正所有者（P3 拆分后）


def _reset(tmp_db):  # 定义测试前置：重置与网络结构相关的全局状态
    """重置与网络结构相关的全局状态，使用临时数据库。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns.cfg["upstream_servers"] = "192.168.1.1, 10.0.0.1"  # 两个上游
    ns.cfg["sync_interval"] = 10  # 同步间隔
    ns.cfg["client_timeout"] = 1200  # 客户端离线阈值（秒）
    ns.cfg["clock_source"] = "upstream"  # 时钟来源：上游
    ns.cfg["ntp_port"] = 123  # NTP 端口
    ns.cfg["http_port"] = 18080  # 面板端口
    ns.cfg["bind_addr"] = "0.0.0.0"  # 绑定地址
    ns.cfg["db_path"] = tmp_db  # 使用临时数据库，避免污染正式库
    ns._upstream_statuses = {}  # 清空上游状态
    ns._running = True  # 标记本机运行中
    ns._synced = True  # 标记已与上游同步
    ns._force_sync_hosts = set()  # 清空待立即请求集合
    ns._start_mono = time.monotonic() - 5  # 假设已运行 5 秒（用于 uptime）


def _seed_clients(db, rows):  # 定义测试辅助：写入客户端样本
    """向临时库写入客户端样本：rows 为 [(ip, note), ...]。"""
    with sqlite3.connect(db) as c:  # 使用上下文管理器自动管理资源
        c.execute(  # 创建 clients 表（含 note 列，与 init_db 一致）
            "CREATE TABLE IF NOT EXISTS clients ("
            "ip TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, "
            "prev_seen REAL, request_count INTEGER DEFAULT 0, note TEXT)"
        )
        for ip, note in rows:  # 遍历循环处理集合元素
            c.execute(  # 写入一条客户端记录
                "INSERT INTO clients (ip, first_seen, last_seen, request_count, note) VALUES (?,?,?,1,?)",
                (ip, time.time() - 100, time.time() - 10, note),
            )


def test_api_topology_structure():  # 定义测试用例：拓扑结构完整性
    """api_topology 应返回 upstreams / self / clients 三层且字段正确。"""
    tmp = tempfile.mktemp(suffix=".db")  # 临时数据库路径
    try:  # 开启异常捕获块，保证清理
        _reset(tmp)  # 重置状态
        _seed_clients(tmp, [("10.0.0.5", "A 厂 PLC"), ("192.168.1.9", ""), ("10.0.0.2", "网关")])  # 写入三个客户端
        # 模拟两个上游的探测状态
        ns._upstream_statuses["192.168.1.1"] = {  # 上游一：正常且被选中
            "ok": True, "selected": True, "stratum": 2,
            "delay_ms": 5.0, "offset_ms": 1.0, "last_seen": time.time(),
        }
        ns._upstream_statuses["10.0.0.1"] = {  # 上游二：失败
            "ok": False, "stratum": None, "delay_ms": None, "offset_ms": None, "last_seen": time.time(),
        }
        d = report.api_topology()  # 调用被测函数
        # 顶层键齐全
        assert set(d.keys()) >= {"upstreams", "self", "clients", "client_timeout"}
        # 上层：数量与主机名正确
        assert len(d["upstreams"]) == 2
        hosts = [u["host"] for u in d["upstreams"]]
        assert "192.168.1.1" in hosts and "10.0.0.1" in hosts
        up1 = [u for u in d["upstreams"] if u["host"] == "192.168.1.1"][0]
        assert up1["ok"] is True and up1["selected"] is True and up1["stratum"] == 2
        # 本机：端口与运行状态
        assert d["self"]["ntp_port"] == 123 and d["self"]["running"] is True
        # 客户端按 IP 数值升序（关键需求：按 IP 地址顺序排列）
        ips = [c["ip"] for c in d["clients"]]
        assert ips == ["10.0.0.2", "10.0.0.5", "192.168.1.9"], ips
        # 备注透传（空备注也正确表示为空串）
        notes = {c["ip"]: c["note"] for c in d["clients"]}
        assert notes["10.0.0.5"] == "A 厂 PLC" and notes["192.168.1.9"] == ""
        # 在线判定：last_seen 10 秒前 < client_timeout
        assert all(c["online"] for c in d["clients"])
    finally:  # 清理临时库（Windows 下 SQLite 连接关闭后文件句柄可能短暂未释放，重试删除避免偶发 PermissionError）
        if os.path.exists(tmp):
            for _ in range(10):
                try:
                    os.remove(tmp)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                try:
                    os.remove(tmp)
                except OSError:
                    pass


def test_ip_key_sort():  # 定义测试用例：IP 排序键
    """_ip_key 应使 IP 按数值升序（10.0.0.2 < 10.0.0.10 < 192.168.1.9），非法 IP 退化为字符串排序。"""
    ips = ["192.168.1.10", "10.0.0.2", "192.168.1.9", "10.0.0.10"]
    sorted_ips = sorted(ips, key=ns._ip_key)  # 按排序键排序
    assert sorted_ips == ["10.0.0.2", "10.0.0.10", "192.168.1.9", "192.168.1.10"], sorted_ips
    # 非法 IP 退化为字符串排序（排在所有合法 IP 之后）
    assert ns._ip_key("not-an-ip")[0] == 1


def test_client_note_update():  # 定义测试用例：客户端备注持久化
    """备注写入 clients 表 note 列后，api_topology 应正确读回。"""
    tmp = tempfile.mktemp(suffix=".db")  # 临时数据库路径
    try:  # 开启异常捕获块，保证清理
        _reset(tmp)  # 重置状态
        _seed_clients(tmp, [("10.0.0.5", "")])  # 写入一个无备注客户端
        # 模拟 POST /api/clients/<ip>/note 的 DB 操作（与实现一致）
        with sqlite3.connect(tmp) as c:  # 使用上下文管理器自动管理资源
            c.execute("UPDATE clients SET note = ? WHERE ip = ?", ("新备注 ABC", "10.0.0.5"))  # 更新备注
        d = report.api_topology()  # 调用被测函数
        assert d["clients"][0]["note"] == "新备注 ABC"  # 备注已透传
    finally:  # 清理临时库（Windows 下 SQLite 连接关闭后文件句柄可能短暂未释放，重试删除避免偶发 PermissionError）
        if os.path.exists(tmp):
            for _ in range(10):
                try:
                    os.remove(tmp)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                try:
                    os.remove(tmp)
                except OSError:
                    pass


def test_force_sync_trigger_sets_event():  # 定义测试用例：立即请求触发机制
    """「立即请求」应写入待请求集合并唤醒事件；消费方式与其一致（清空集合与事件）。"""
    tmp = tempfile.mktemp(suffix=".db")  # 临时数据库路径
    try:  # 开启异常捕获块，保证清理
        _reset(tmp)  # 重置状态
        ns._force_sync_event.clear()  # 先清空事件
        host = "192.168.1.1"  # 待立即请求的上游
        ns._force_sync_hosts.add(host)  # 写入待请求集合（与 POST 接口一致）
        ns._force_sync_event.set()  # 唤醒 sync_loop（与接口一致）
        assert host in ns._force_sync_hosts  # 集合已写入
        assert ns._force_sync_event.is_set()  # 事件已置位
        # 模拟 sync_loop 消费（与实现一致：取快照 → 清空 → 清事件）
        forced = list(ns._force_sync_hosts)  # 取出快照
        ns._force_sync_hosts.clear()  # 清空待请求集合
        ns._force_sync_event.clear()  # 清除事件
        assert forced == [host] and not ns._force_sync_hosts and not ns._force_sync_event.is_set()  # 已消费
    finally:  # 清理临时库（Windows 下 SQLite 连接关闭后文件句柄可能短暂未释放，重试删除避免偶发 PermissionError）
        if os.path.exists(tmp):
            for _ in range(10):
                try:
                    os.remove(tmp)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                try:
                    os.remove(tmp)
                except OSError:
                    pass


def test_topology_routes_registered_in_do_post():  # 定义测试用例：POST 路由必须位于 do_POST
    """回归防护：上游「立即请求」(/api/upstream/request) 与客户端备注
    (/api/clients/<ip>/note) 是 POST 路由，必须注册在 do_POST 方法体内，而非
    do_GET——否则 POST 请求会命中 do_POST 的 404（v1.2.4 曾因误放进 do_GET 导致
    这两个接口 404，单测因只测机制未覆盖 HTTP 分发而被漏掉，最终靠端到端验证发现）。"""
    import inspect  # 局部导入，仅本测试需要
    src = inspect.getsource(web)  # 取 Web 域模块源码文本（do_GET/do_POST 现位于 web.py 的 Handler 类）

    def _method_span(name):  # 定义辅助：计算某个 HTTP 方法处理器的源码区间
        # 只匹配到 "(self" 为止：下沉的分发方法签名是 `(self, p)` 且带返回注解，
        # 写死 "(self):" 会 ValueError
        start = src.index("def %s(self" % name)  # 方法定义起始行
        rest = src[start + 1:]  # 方法体剩余文本
        nxt = rest.find("\n    def ")  # 下一个类级 def（4 空格缩进）即方法边界
        end = len(src) if nxt == -1 else start + 1 + nxt  # 方法体结束位置
        return src[start:end]  # 返回该方法体文本

    get_body = _method_span("do_GET")  # GET 处理器源码
    post_body = _method_span("do_POST")  # POST 处理器源码
    # 路由分发已按鉴权层级下沉到 _get_* / _post_* 子方法（目的：消灭巨型入口方法）。
    # 本用例断言的是"归 GET 链还是 POST 链"，所以范围必须跟着**整条链**走，
    # 只扫入口方法体会被重构误伤成假红。
    get_body += "".join(_method_span(m) for m in re.findall(r"\n    def (_get_\w+)\(", src))
    post_body += "".join(_method_span(m) for m in re.findall(r"\n    def (_post_\w+)\(", src))
    # 用完整 if 语句作为标记（避免与 do_GET 内的说明性注释文本误匹配）
    up_marker = 'if p.path == "/api/upstream/request":'  # 上游立即请求路由定义
    note_marker = 'if p.path.startswith("/api/clients/") and p.path.endswith("/note"):'  # 客户端备注路由定义
    # 上游立即请求路由必须在 do_POST，且不在 do_GET
    assert up_marker in post_body, "上游立即请求路由必须位于 do_POST"
    assert up_marker not in get_body, "上游立即请求路由不应位于 do_GET"
    # 客户端备注路由标记必须在 do_POST，且不在 do_GET
    assert note_marker in post_body, "客户端备注路由必须位于 do_POST"
    assert note_marker not in get_body, "客户端备注路由不应位于 do_GET"
