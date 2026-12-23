# -*- coding: utf-8 -*-
"""运行报表与构建签名配置单元测试。"""
import os  # 导入 os 模块供本程序使用
import tempfile  # 导入 tempfile 模块供本程序使用
import time  # 导入 time 模块供本程序使用

import ntp_server as ns  # 导入被测模块
import licensing  # 域模块：符号已从主模块搬到这里
import report  # 域模块：符号已从主模块搬到这里
import storage  # 存储与审计域（P3 拆分后这些符号的真正所有者）


def _reset():
    """重置测试相关全局状态。"""
    ns.cfg = dict(ns.DEFAULTS)  # 恢复默认配置
    ns._synced = True  # 已同步
    licensing._activated = True  # 已激活
    licensing._activation_info = {"expire_date": "PERMANENT", "message": "授权有效"}  # 永久授权


# ---------- 百分位数 ----------

def test_percentile_basic():
    """P95 计算应正确（线性插值）。"""
    vals = list(range(1, 101))  # 1~100
    assert abs(report._percentile(vals, 95) - 95.05) < 0.2


def test_percentile_empty_and_single():
    """空列表与单元素边界。"""
    assert report._percentile([], 95) == 0.0
    assert report._percentile([7.5], 95) == 7.5


# ---------- 运行报表 ----------

def test_report_contains_key_stats():
    """报告应包含偏差统计、可用率、客户端、告警与授权信息。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["alarm_file"] = os.path.join(td, "alarm.log")
        ns.cfg["sync_interval"] = 60
        storage.init_db()
        # 写入 10 个偏差样本（平均 100ms）
        for i in range(10):  # 遍历循环处理集合元素
            storage.record_offset_history(0.1, 0.02, "ntp.test")
        # 写入请求记录
        with storage._db_lock:  # 使用上下文管理器自动管理资源
            storage._db.execute(
                "INSERT INTO requests (ts, client_ip, client_port, version, mode, offset) VALUES (?,?,?,?,?,?)",
                (time.time(), "192.168.1.99", 12345, 4, 3, 0.1))
            storage._db.commit()
        # 写入一条周期内告警
        with open(ns.cfg["alarm_file"], "w", encoding="utf-8") as f:  # 使用上下文管理器自动管理资源
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [WARNING] 时间偏差过大: 测试告警\n")
        html = report.build_run_report("daily")
        assert "运行日报" in html
        assert "100.0 ms" in html  # 平均偏移
        assert "192.168.1.99" in html  # Top 客户端
        assert "时间偏差过大" in html  # 告警摘要
        assert "永久授权" in html  # 授权信息
        assert "ntp.test" in html  # 上游分布
        storage._db.close()
        storage._db = None


def test_report_weekly_period_label():
    """周报应显示正确区间标签。"""
    _reset()
    with tempfile.TemporaryDirectory() as td:
        ns.cfg["db_path"] = os.path.join(td, "t.db")
        ns.cfg["alarm_file"] = ""
        storage.init_db()
        html = report.build_run_report("weekly")
        assert "周报（近 7 天）" in html
        storage._db.close()
        storage._db = None


# ---------- 构建签名配置 ----------

def test_sign_config_missing_returns_none(tmp_path, monkeypatch):
    """签名配置文件缺失时应返回 None（构建照常跳过签名）。"""
    import build_release as br  # 导入构建脚本模块
    monkeypatch.setattr(br, "SIGN_CONFIG", str(tmp_path / "nonexistent.json"))  # 指向不存在路径
    assert br.load_sign_config() is None


def test_sign_config_incomplete_returns_none(tmp_path, monkeypatch):
    """缺少证书字段的配置应返回 None。"""
    import build_release as br  # 导入构建脚本模块
    cfg_file = tmp_path / "sign_config.json"  # 设置/更新变量值
    cfg_file.write_text('{"timestamp_url": "http://ts.example.com"}', encoding="utf-8")
    monkeypatch.setattr(br, "SIGN_CONFIG", str(cfg_file))  # 替换配置路径
    assert br.load_sign_config() is None


def test_find_signtool_locates_exe():
    """本机应能定位 signtool.exe（Windows SDK 已安装）。"""
    import build_release as br  # 导入构建脚本模块
    tool = br.find_signtool()  # 设置/更新变量值
    assert tool is not None and tool.lower().endswith("signtool.exe")
