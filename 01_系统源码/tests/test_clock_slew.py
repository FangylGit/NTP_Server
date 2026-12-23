# -*- coding: utf-8 -*-
"""slew 微调与 holdover 保持模式单元测试。"""
import os  # 导入 os 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import report  # 域模块：符号已从主模块搬到这里
import webauth  # 域模块：符号已从主模块搬到这里
import holdover  # 域模块：符号已从主模块搬到这里
import upstream  # 域模块：符号已从主模块搬到这里
import storage  # 存储与审计域（P3 拆分后这些符号的真正所有者）


def _reset_state():
    """重置 slew/holdover 相关全局状态，保证测试间互不污染。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    upstream._slew_active = False  # 微调未激活
    upstream._slew_base_units = 156250  # 典型 tick 基准
    upstream._slew_base_disabled = True  # 原始 disabled 标志
    holdover._drift_samples = []  # 清空漂移样本
    holdover._holdover = False  # 退出 holdover
    holdover._holdover_since = 0.0  # 清空保持起点
    holdover._holdover_base_offset = 0.0  # 清空基准偏移
    holdover._holdover_drift = 0.0  # 清空漂移率
    holdover._holdover_expired = False  # 清空超时标志
    ns._offset_over_count = 0  # 清空连续超阈值计数


# ---------- compute_slew_adjustment 纯函数 ----------

def test_slew_zero_offset_keeps_base():
    """偏移为 0 时不改变时钟速率（调整量=基准值）。"""
    _reset_state()
    assert upstream.compute_slew_adjustment(0.0, 156250, 200) == 156250


def test_slew_positive_offset_speeds_up_clock():
    """本机偏慢（正偏移）→ 增大调整量让时钟走快。"""
    _reset_state()
    assert upstream.compute_slew_adjustment(0.3, 156250, 200) > 156250


def test_slew_negative_offset_slows_down_clock():
    """本机偏快（负偏移）→ 减小调整量让时钟走慢。"""
    _reset_state()
    assert upstream.compute_slew_adjustment(-0.3, 156250, 200) < 156250


def test_slew_clamped_at_max_ppm():
    """超大偏移时速率被钳制在 max_ppm 内。"""
    _reset_state()
    target = upstream.compute_slew_adjustment(100.0, 156250, 200)
    # 200ppm 对应的 delta = 200/1e6 * 156250 ≈ 31
    assert target <= 156250 + 32


def test_slew_proportional_small_offset():
    """小偏移对应小速率（比例控制）。"""
    _reset_state()
    small = upstream.compute_slew_adjustment(0.1, 156250, 200) - 156250
    large = upstream.compute_slew_adjustment(0.5, 156250, 200) - 156250
    assert 0 < small < large


# ---------- 漂移率估算 ----------

def test_estimate_drift_insufficient_samples():
    """样本不足 2 个时漂移率返回 0。"""
    _reset_state()
    holdover._drift_samples = [(time.time(), 0.1)]
    assert holdover._estimate_drift() == 0.0


def test_estimate_drift_short_span():
    """样本时间跨度 <300s 时回归不可靠，返回 0。"""
    _reset_state()
    now = time.time()
    holdover._drift_samples = [(now, 0.1), (now + 60, 0.2)]
    assert holdover._estimate_drift() == 0.0


def test_estimate_drift_linear_slope():
    """线性漂移样本应回归出正确斜率。"""
    _reset_state()
    now = time.time()
    # 每小时漂移 36ms → 10ppm
    holdover._drift_samples = [(now - 3600, 0.0), (now - 1800, 0.018), (now, 0.036)]
    drift = holdover._estimate_drift()
    assert abs(drift - 0.036 / 3600) < 1e-7


def test_estimate_drift_clamped():
    """极端样本的漂移率被钳制在 ±5000ppm。"""
    _reset_state()
    now = time.time()
    holdover._drift_samples = [(now - 400, 0.0), (now, 100.0)]  # 400 秒漂移 100 秒（异常）
    drift = holdover._estimate_drift()
    assert drift == 5000.0 / 1_000_000.0


# ---------- holdover 状态机 ----------

def test_holdover_enter_and_extrapolate():
    """进入 holdover 后偏移按漂移率外推。"""
    _reset_state()
    holdover._holdover_since = time.time() - 100  # 模拟 100 秒前进入
    holdover._holdover = True
    holdover._holdover_base_offset = 0.2
    holdover._holdover_drift = 1e-5  # 10ppm
    holdover._update_holdover_offset()
    # 外推值 ≈ 0.2 + 1e-5 * 100 = 0.201
    assert abs(ns._time_offset - 0.201) < 0.005


def test_holdover_expiry_marks_flag():
    """超过最长保持时间后标记 expired。"""
    _reset_state()
    ns.cfg["holdover_max_hours"] = 1  # 1 小时上限
    ns.cfg["alarm_file"] = ""  # 不写告警文件
    holdover._holdover = True
    holdover._holdover_since = time.time() - 3700  # 已超过 1 小时
    holdover._holdover_base_offset = 0.1
    holdover._holdover_drift = 0.0
    holdover._update_holdover_offset()
    assert holdover._holdover_expired is True


def test_holdover_exit_clears_state():
    """退出 holdover 后标志被清除。"""
    _reset_state()
    holdover._holdover = True
    holdover._holdover_expired = True
    holdover._exit_holdover()
    assert holdover._holdover is False
    assert holdover._holdover_expired is False


# ---------- /metrics 指标文本 ----------

def test_metrics_contains_core_indicators():
    """指标文本应包含核心指标行。"""
    _reset_state()
    text = report.api_metrics()
    assert "ntp_time_offset_ms" in text
    assert "ntp_requests_total" in text
    assert "license_activated" in text
    assert "ntp_holdover_active" in text
    assert text.endswith("\n")


def test_metrics_label_escaping():
    """标签值中的特殊字符应被正确转义。"""
    assert report._metrics_escape('a"b\\c') == 'a\\"b\\\\c'


# ---------- 偏差历史 ----------

def test_offset_history_record_and_query():
    """写入偏差历史后可按范围查询降采样结果（含桶内极值与窗口摘要）。"""
    _reset_state()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["log_retention_days"] = 30
        storage.init_db()
        storage.record_offset_history(0.123, 0.02, "test.ntp")
        res = storage.api_offset_history("1h")
        # v1.5.0：返回体由「数组」改为「对象」——数据点之外还要带窗口元信息（阈值/跨度/桶宽）
        assert isinstance(res, dict), "趋势接口必须返回对象（含 points 与 summary）"
        assert res["range"] == "1h" and res["span_s"] == 3600 and res["bucket_s"] == 60
        rows = res["points"]
        assert len(rows) == 1
        assert abs(rows[0]["offset_ms"] - 123.0) < 0.5
        assert abs(rows[0]["min_ms"] - 123.0) < 0.5
        assert abs(rows[0]["max_ms"] - 123.0) < 0.5
        assert rows[0]["anomalies"] == 0
        assert res["summary"]["samples"] == 1
        assert abs(res["summary"]["max_abs_ms"] - 123.0) < 0.5
        storage._db.close()
        storage._db = None


def test_offset_history_bucket_keeps_extremes_not_only_mean():
    """桶均值会把瞬时尖峰抹平 —— 必须同时给出桶内极值与超阈值样本数。

    这条用例锁的是本次迭代的核心动机：只返回均值时，"800ms 的尖峰 + 2ms 的常态"
    在同 3 分钟桶里平均成 ~400ms 甚至更低，趋势图看不出任何异常。
    """
    _reset_state()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["log_retention_days"] = 30
        ns.cfg["max_accept_offset"] = 0.1  # 100ms 阈值（秒）
        storage.init_db()
        # 同一分钟内三条：一条大尖峰 + 两条常态
        for off in (0.8, 0.002, 0.003):
            storage.record_offset_history(off, 0.01, "test.ntp")
        res = storage.api_offset_history("1h")
        assert res["threshold_ms"] == 100.0, "阈值必须由 max_accept_offset 换算而来"
        assert len(res["points"]) == 1, "同桶内应聚合为一个点"
        p = res["points"][0]
        assert abs(p["max_ms"] - 800.0) < 1.0, "桶内极值被抹平：尖峰在图上不可见"
        assert p["anomalies"] == 1, "超阈值样本数统计错误"
        assert abs(p["offset_ms"]) < 400.0, "均值本就该远小于尖峰（正是要暴露的问题）"
        assert res["summary"]["anomalies"] == 1
        assert abs(res["summary"]["max_abs_ms"] - 800.0) < 1.0
        storage._db.close()
        storage._db = None


def test_offset_history_threshold_zero_disables_anomaly_counting():
    """max_accept_offset=0 表示「不告警」→ 不得把每条样本都算成异常。"""
    _reset_state()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["log_retention_days"] = 30
        ns.cfg["max_accept_offset"] = 0
        storage.init_db()
        storage.record_offset_history(5.0, 0.01, "test.ntp")  # 5 秒的离谱偏差
        res = storage.api_offset_history("1h")
        assert res["threshold_ms"] == 0.0
        assert res["points"][0]["anomalies"] == 0, "阈值为 0 时不应判异常（0=不告警）"
        assert res["summary"]["anomalies"] == 0
        storage._db.close()
        storage._db = None


def test_offset_history_empty_window_has_no_division_error():
    """空窗口（无任何样本）必须干净返回 0 值摘要，不得抛除零。"""
    _reset_state()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["log_retention_days"] = 30
        storage.init_db()
        res = storage.api_offset_history("7d")
        assert res["points"] == []
        assert res["summary"] == {"samples": 0, "avg_ms": 0.0, "p95_abs_ms": 0.0,
                                  "max_abs_ms": 0.0, "anomalies": 0}
        storage._db.close()
        storage._db = None


# ---------- 默认密码强制改密判定 ----------

def test_must_change_password_default():
    """首跑置位 force_change 标志后应强制改密（H5：不再依赖出厂默认口令判定）。"""
    _reset_state()
    ns.cfg["admin_pw_force_change"] = True
    assert webauth.must_change_password() is True


def test_must_change_password_after_change():
    """admin_pw_force_change 置 False 后不再强制改密。"""
    _reset_state()
    ns.cfg["admin_pw_force_change"] = False
    assert webauth.must_change_password() is False


def test_ensure_admin_password_first_run_keeps_default_password(tmp_path):
    """历史弱口令 admin@123 视为出厂占位：首跑替换为随机口令并置强制改密标志。"""
    _reset_state()
    ns.cfg["admin_password"] = "admin@123"
    saved = ns._config_path
    saved_data = getattr(ns, "DATA_DIR", None)
    ns._config_path = str(tmp_path / "config.ini")  # 隔离落盘，避免污染仓库配置
    ns.DATA_DIR = str(tmp_path)
    try:
        webauth.ensure_admin_password_first_run()
    finally:
        ns._config_path = saved
        if saved_data is not None:
            ns.DATA_DIR = saved_data
    assert ns.cfg["admin_password"] != "admin@123"
    assert ns.cfg["admin_pw_force_change"] is True
    assert (tmp_path / "admin_initial_password.txt").is_file()


def test_ensure_admin_password_first_run_fills_empty(tmp_path):
    """配置里没有口令时随机生成强口令，并写一次性初始口令清单。"""
    _reset_state()
    ns.cfg["admin_password"] = ""
    saved = ns._config_path
    saved_data = getattr(ns, "DATA_DIR", None)
    ns._config_path = str(tmp_path / "config.ini")
    ns.DATA_DIR = str(tmp_path)
    try:
        webauth.ensure_admin_password_first_run()
    finally:
        ns._config_path = saved
        if saved_data is not None:
            ns.DATA_DIR = saved_data
    pw = ns.cfg["admin_password"]
    assert pw and pw != "admin@123"
    assert webauth.check_password_strength(pw)[0] is True
    assert ns.cfg["admin_pw_force_change"] is True
    manifest = tmp_path / "admin_initial_password.txt"
    assert manifest.is_file() and pw in manifest.read_text(encoding="utf-8")


def test_ensure_admin_password_first_run_keeps_custom(tmp_path):
    """已设置非默认口令时不覆盖。"""
    _reset_state()
    ns.cfg["admin_password"] = "MyStrongPass123"
    ns.cfg["admin_pw_force_change"] = True  # 模拟已改过密
    saved = ns._config_path
    ns._config_path = str(tmp_path / "config.ini")
    try:
        webauth.ensure_admin_password_first_run()
    finally:
        ns._config_path = saved
    assert ns.cfg["admin_password"] == "MyStrongPass123"
