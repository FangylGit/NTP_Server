# -*- coding: utf-8 -*-
"""同步倒计时 / 「同步中…」显示缺陷的回归测试。

背景（真实缺陷，已复现）：
  面板「下次同步倒计时」原先以 `上一轮开始时刻 + sync_interval` 为基准，
  未计入单轮查询本身的耗时。当某个上游不可达（尤其是域名解析阻塞）时，
  单轮耗时可能远超间隔，倒计时会被提前吃完，于是面板长时间停留在「同步中…」，
  看起来像"一直显示同步中"。

修复要点（本文件固化这些不变量）：
  1. 倒计时基准由同步线程在"本轮结束、进入休眠前"写入：`本刻 + 间隔`；
  2. 后端下发 `syncing` 标志，面板仅在真正查询上游时显示「同步中…」；
  3. 域名解析必须带超时 + 缓存，避免单轮耗时被 DNS 拖长；
  4. `_filter_samples` 需透传最优样本的元信息（层级/根延迟/参考源/闰秒位）。

注意：本测试全部使用 clock_source=local，不会改动本机时钟。
"""
import threading  # 导入 threading 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import report  # 域模块：符号已从主模块搬到这里
import upstream  # 域模块：符号已从主模块搬到这里


def _reset():
    """重置测试相关全局状态，避免用例之间互相污染。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns._last_sync_attempt = 0.0  # 清空上次同步尝试时刻
    ns._last_sync_ok = False  # 清空上次同步结果
    ns._syncing = False  # 不在同步中
    ns._next_sync_at = 0.0  # 清空下一轮基准
    ns._upstream_statuses = {}  # 清空上游状态
    ns._sync_fail_count = 0  # 连续失败计数归零
    upstream._dns_cache.clear()  # 清空域名解析缓存


# ---------- 域名解析：限时 + 缓存 ----------

def test_is_ipv4_literal():
    """IPv4 点分字面量判定：只有合法四段才是。"""
    assert upstream._is_ipv4_literal("192.0.2.1")  # 合法
    assert upstream._is_ipv4_literal("10.0.0.255")
    assert not upstream._is_ipv4_literal("256.1.1.1")  # 段值越界
    assert not upstream._is_ipv4_literal("1.2.3")  # 段数不足
    assert not upstream._is_ipv4_literal("ntp.aliyun.com")  # 域名
    assert not upstream._is_ipv4_literal("")  # 空串


def test_resolve_host_bounded_passthrough_literal():
    """已是 IP 字面量时应原样返回，且不写入缓存（无需解析）。"""
    _reset()
    assert upstream.resolve_host_bounded("192.0.2.1") == "192.0.2.1"
    assert "192.0.2.1" not in upstream._dns_cache  # 字面量不占缓存


def test_resolve_host_bounded_is_bounded_and_cached():
    """不可解析的域名必须"限时返回"而非长时间阻塞，且失败结果被缓存。"""
    _reset()
    bad = "this-host-does-not-exist.invalid"  # .invalid 为保留 TLD，必然解析失败
    t0 = time.time()  # 计时起点
    r = upstream.resolve_host_bounded(bad, timeout=0.5)  # 限时解析
    dt = time.time() - t0  # 实际耗时
    assert r is None  # 解析失败返回 None
    assert dt < 2.0  # 关键：不得长时间阻塞（旧实现下 getaddrinfo 可阻塞数十秒）

    # 失败结果已写入缓存 → 第二次调用应几乎瞬时返回
    t1 = time.time()  # 计时起点
    assert upstream.resolve_host_bounded(bad, timeout=0.5) is None
    assert time.time() - t1 < 0.05  # 命中失败缓存，不再真正解析


def test_resolve_host_bounded_cache_cap():
    """缓存条目过多时应被清理，避免无限增长。"""
    _reset()
    for i in range(70):  # 塞入超过上限的条目
        upstream._dns_cache["h%d.example" % i] = ("10.0.0.%d" % (i % 255), time.time())
    # 触发一次真实解析（无效域名），内部应先清空再写入
    upstream.resolve_host_bounded("another-does-not-exist.invalid", timeout=0.3)
    assert len(upstream._dns_cache) <= 65  # 已被裁剪


# ---------- 采样滤波：元信息透传 ----------

def _fake_sample(offset, delay, stratum=2, root_delay=0.005,
                 root_dispersion=0.007, ref_id="GPS ", leap=0):
    """构造一条仿真采样结果。"""
    return {
        "offset": offset, "delay": delay, "server_time": time.time(),
        "leap": leap, "stratum": stratum, "root_delay": root_delay,
        "root_dispersion": root_dispersion, "ref_id": ref_id, "kod": None,
    }


def test_filter_samples_propagates_metadata():
    """滤波结果必须带出最优样本的层级/根延迟/根离散/参考源/闰秒位。"""
    samples = [_fake_sample(0.010, 0.020), _fake_sample(0.012, 0.015),
               _fake_sample(0.011, 0.018)]
    r = upstream._filter_samples(samples, 1.0)
    assert r is not None
    for key in ("stratum", "root_delay", "root_dispersion", "ref_id", "leap"):
        assert key in r, "缺少字段 %s（面板会显示为空）" % key
    assert r["stratum"] == 2  # 层级取自最优样本
    assert abs(r["root_delay"] - 0.005) < 1e-9  # 根延迟不再恒为 0
    assert r["ref_id"] == "GPS "  # 参考源不再恒为 "—"
    # 往返延迟应取最小者（0.015）
    assert abs(r["delay"] - 0.015) < 1e-9


def test_filter_samples_single_sample_keeps_metadata():
    """仅 1 个样本时同样需要带出元信息。"""
    r = upstream._filter_samples([_fake_sample(0.02, 0.03, stratum=3, ref_id="PPS ")], 1.0)
    assert r is not None
    assert r["stratum"] == 3
    assert r["ref_id"] == "PPS "


def test_filter_samples_rejects_out_of_range():
    """全部样本超限时应返回 None。"""
    assert upstream._filter_samples([_fake_sample(5.0, 0.01)], 1.0) is None


# ---------- sync_loop：基准写入时机 + syncing 标志 ----------

def test_sync_loop_writes_next_basis_after_round(monkeypatch):
    """核心回归：倒计时基准 = 本轮结束时刻 + 间隔（已计入单轮查询耗时）。

    旧实现在"本轮开始"就写基准，导致 `next_sync_at - _last_sync_attempt` 恰好等于间隔；
    修复后该差值应为「间隔 + 单轮查询耗时」。同时验证 syncing 标志在休眠期为 False。
    """
    _reset()
    interval = 3  # 缩短间隔以加快用例
    query_secs = 1.0  # 模拟单轮查询耗时（旧实现未计入这一段）

    ns.cfg.update({
        "upstream_servers": "192.0.2.1",  # 不真正联网：query 已被替换
        "sync_interval": interval,
        "sync_samples": 1,
        "sync_timeout": 1.0,
        "clock_source": "local",  # 关键：不校准本机时钟，避免影响系统
        "max_accept_offset": 1.0,
        "alarm_sync_fail_threshold": 0,  # 关闭失败告警
        "alarm_offset_threshold_ms": 0,  # 关闭偏差告警
    })

    def fake_query(server, samples, timeout, reject_offset, diag=None):
        """替换真实上游查询：固定耗时后返回一条仿真结果。

        注意：v1.2.5 起 query_upstream_samples 的签名新增 reject_offset（硬过滤阈值）
        与 diag（诊断字典）两个参数，本桩函数须与之一致，否则 sync_loop 调用会抛
        TypeError（测试套件曾因签名不同步而整体失败，特此固化）。
        """
        time.sleep(query_secs)  # 模拟查询耗时
        return {"offset": 0.01, "delay": 0.02, "samples": 1, "stratum": 2,
                "root_delay": 0.005, "root_dispersion": 0.007,
                "ref_id": "GPS ", "leap": 0}

    monkeypatch.setattr(upstream, "query_upstream_samples", fake_query)  # 打桩

    ns._running = True  # 允许循环运行
    th = threading.Thread(target=ns.sync_loop, daemon=True)  # 启动同步线程
    th.start()

    samples_seen = []  # 记录 (是否同步中, 基准, 采样时刻)
    deadline = time.time() + 8.0  # 最多观察 8 秒
    try:
        while time.time() < deadline:
            samples_seen.append((bool(ns._syncing), float(ns._next_sync_at), time.time()))
            time.sleep(0.02)  # 20ms 采样一次
            # 已观察到"同步中→已结束"的完整翻转即可停止
            flags = [s[0] for s in samples_seen]
            if True in flags and flags[-1] is False and ns._next_sync_at > 0 and \
                    ns._next_sync_at - ns._last_sync_attempt > interval + 0.5:
                break
    finally:
        ns._running = False  # 停止同步线程
        th.join(timeout=5.0)  # 等待线程退出

    # 1) 必须观察到"正在同步"的状态（面板据此显示「同步中…」）
    assert any(s[0] for s in samples_seen), "未观察到 syncing=True"

    # 2) 核心断言：基准差值 > 间隔，说明单轮查询耗时已计入（旧实现此处恰好等于间隔）
    delta = ns._next_sync_at - ns._last_sync_attempt
    assert delta > interval + 0.5, (
        "倒计时基准未计入单轮查询耗时：delta=%.2f, interval=%d" % (delta, interval))
    assert delta < interval + query_secs + 2.0  # 也不应离谱

    # 3) 休眠期间倒计时必须为正：绝不出现"没在同步却显示「同步中…」"
    bad = [(s, nt, t) for (s, nt, t) in samples_seen if (not s) and nt > 0 and (nt - t) < -0.4]
    assert not bad, "休眠期倒计时已归零（面板会误显示「同步中…」）：%r" % bad[:3]

    # 4) 休眠期确实存在一段"可读倒计时"（而非一直处于同步中）
    assert any((not s) and nt > 0 and (nt - t) > 1.0
               for (s, nt, t) in samples_seen), "休眠期未出现正常倒计时"


def test_api_status_syncing_default_false():
    """状态接口默认应下发 syncing=False，避免面板一上来就显示「同步中…」。"""
    _reset()
    st = report.api_status()
    assert st["syncing"] is False
    assert st["next_sync_at"] == 0
