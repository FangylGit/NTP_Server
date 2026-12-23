# -*- coding: utf-8 -*-
"""客户端升级包上传 / 归档 / 灰度下发（P1-8）单元测试。

这些用例针对的是"看着像能上传、其实把现场搞坏"的几类事故：
  1) 上传的不是 exe（比如把 NTPClient.zip 传到了这个入口）——必须拒绝，否则全场终端
     都会收到一个打不开的"升级包"，升级全部失败且原因难查；
  2) 上传的 exe 读不到版本资源 —— 也必须拒绝：升级靠"目标版本 vs 上报版本"驱动比对，
     读不到版本会让客户端永远处于"版本不符"、无限重复下载重启；
  3) 覆盖旧包必须**先归档**，否则灰度翻车时无法把上一版重新发下去；
  4) 灰度必须**确定性**（同一次灰度重复调用命中同一批机器），否则运维无法对账。
"""
import hashlib  # 校验缓存里的摘要确实是新包的
import os  # 路径与文件操作
import struct  # 构造最小 PE 头
import sys  # 模块路径
import time  # 归档文件名时间戳

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import clients  # noqa: E402  受管客户端域
import ntp_server as ns  # noqa: E402  主模块
import storage  # noqa: E402  存储域


# 一个真实带版本资源的系统 exe（本机必有；只读取字节，不做任何写入）
_REAL_EXE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")


def _mz_header(e_lfanew, tail=0x200):
    """构造 DOS 头 + 指定 e_lfanew 的字节流。

    注意：buffer 必须先够长（≥0x40）才能 pack_into 到 0x3C —— 否则 struct 直接报错，
    被测函数根本没被调用到（这类"测试自己写错、却以为防线生效"是假绿的常见来源）。
    """
    buf = bytearray(b"MZ" + b"\x00" * (0x40 - 2))  # 长度恰为 0x40，足够写下 e_lfanew
    struct.pack_into("<I", buf, 0x3C, e_lfanew)  # DOS 头 0x3C 处 = PE 头偏移
    buf += b"\x00" * tail
    return bytes(buf)


def _minimal_pe_no_version():
    """构造"PE 头合法但读不到版本资源"的字节流。

    用途：验证"版本资源缺失必须被拒绝"这条防线（用假 exe 走通 PE 校验，再让它卡在版本检查）。
    """
    buf = bytearray(b"MZ" + b"\x00" * (0x40 - 2))
    struct.pack_into("<I", buf, 0x3C, 0x40)  # e_lfanew 指向紧随其后的 PE 签名
    buf += b"PE\x00\x00"
    buf += b"\x00" * 0x200
    return bytes(buf)


@pytest.fixture()
def tmp_env(tmp_path):
    """临时 db_path + 临时升级包目录 + 真建库，用完还原全局状态。"""
    saved_cfg = ns.cfg
    saved_db = storage._db
    saved_cache = dict(clients._CLIENT_PKG_CACHE)
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["log_dir"] = str(tmp_path)
    ns.cfg["client_upgrade_dir"] = str(tmp_path / "升级包")  # 绝对路径 → 不污染工程目录
    storage.init_db()
    try:
        yield tmp_path
    finally:
        try:
            if storage._db is not None and storage._db is not saved_db:
                storage._db.close()
        except Exception:
            pass
        storage._db = saved_db
        clients._CLIENT_PKG_CACHE["key"] = saved_cache["key"]
        clients._CLIENT_PKG_CACHE["info"] = saved_cache["info"]
        ns.cfg = saved_cfg


def _add_client(mc, ip, version="1.0.0"):
    """插入一行受管客户端台账记录。"""
    with storage._db_lock:
        storage._db.execute(
            "INSERT INTO managed_clients (machine_code, hostname, ip, client_version, last_seen) "
            "VALUES (?, ?, ?, ?, ?)", (mc, mc, ip, version, time.time()))
        storage._db.commit()


# ---------------------------------------------------------------- PE 头校验
def test_pe_header_accepts_real_exe():
    assert os.path.isfile(_REAL_EXE), "本机缺少基准 exe，无法执行该用例"
    with open(_REAL_EXE, "rb") as f:
        data = f.read()
    assert clients._pe_header_ok(data) is True


def test_pe_header_rejects_zip_and_junk():
    """zip / 文本 / 空内容都不是 PE —— 必须拒绝（历史上最容易被误传的就是 zip）。"""
    assert clients._pe_header_ok(b"") is False
    assert clients._pe_header_ok(b"PK\x03\x04" + b"\x00" * 100) is False
    assert clients._pe_header_ok(b"this is not an exe at all") is False
    # 只有 MZ 没有 PE 签名（DOS 时代的可执行文件）也不能当升级包
    assert clients._pe_header_ok(b"MZ" + b"\x00" * 0x100) is False


def test_pe_header_rejects_truncated_pointers():
    """e_lfanew 越界或指向 DOS 头内部时必须判否，不得抛异常。"""
    assert clients._pe_header_ok(_mz_header(0xFFFF0000)) is False, "e_lfanew 指向文件外应判否"
    assert clients._pe_header_ok(_mz_header(0x10)) is False, "e_lfanew 指向 DOS 头内部应判否"
    assert clients._pe_header_ok(_mz_header(0x40)) is False, "0x40 处不是 PE 签名应判否"


# ---------------------------------------------------------------- 安装升级包
def test_install_real_exe_writes_pkg_and_reports_version(tmp_env):
    with open(_REAL_EXE, "rb") as f:
        data = f.read()
    res = clients.install_upgrade_package(data, filename="NTPClient.exe")
    assert res["ok"] is True, res
    info = res["info"]
    # 版本号随宿主 Windows 的 build 变化（开发机 Win10 为 10.0.19041，GitHub
    # Runner 的 Server 2025 为 10.0.26100），不能硬编码具体 build；改为与从这个
    # 真实 exe 动态读出的三段式版本一致（install 内部用的是同一个读取函数）。
    real_ver = clients._win_file_version(_REAL_EXE)
    assert real_ver, "基准 exe 缺少版本资源：%s" % _REAL_EXE
    assert info["version"] == "%d.%d.%d" % real_ver[:3]
    assert info["size"] == len(data)
    assert os.path.isfile(os.path.join(str(tmp_env), "升级包", "NTPClient.exe"))
    assert res["previous_version"] is None  # 首次安装，没有旧包
    assert res["archived"] is None


def test_install_second_package_archives_previous(tmp_env):
    """第二次上传必须把第一版归档进 历史/，且历史文件名带版本号。"""
    with open(_REAL_EXE, "rb") as f:
        data = f.read()
    first = clients.install_upgrade_package(data)
    assert first["ok"] is True
    second = clients.install_upgrade_package(data)
    assert second["ok"] is True
    assert second["previous_version"] == first["info"]["version"]
    assert second["archived"] and second["archived"].startswith("NTPClient_")
    hist = os.path.join(str(tmp_env), "升级包", "历史", second["archived"])
    assert os.path.isfile(hist), "旧包没有归档，灰度回滚将无包可用"
    assert second["same_version"] is True  # 同版本重传要如实标注
    # 归档名必须能被列清单解析回版本号（否则历史列表版本列全是空的）
    listed = [h for h in clients.list_upgrade_packages()["history"] if h["name"] == second["archived"]]
    assert listed and listed[0]["version"] == first["info"]["version"]


def test_install_rejects_non_pe_and_leaves_existing_pkg_intact(tmp_env):
    """上传非法文件时，现有升级包必须原封不动（不能"先删后写"造成空窗）。"""
    with open(_REAL_EXE, "rb") as f:
        data = f.read()
    assert clients.install_upgrade_package(data)["ok"] is True
    bad = clients.install_upgrade_package(b"PK\x03\x04not an exe", filename="NTPClient.zip")
    assert bad["ok"] is False
    assert "PE" in bad["message"] or "可执行文件" in bad["message"]
    # 原包仍在、摘要不变
    after = clients._client_pkg_info()
    assert after and after["size"] == len(data)
    # 临时文件不能残留
    leftovers = [n for n in os.listdir(os.path.join(str(tmp_env), "升级包"))
                 if n.endswith(".uploading")]
    assert leftovers == [], "失败上传残留了临时文件：%s" % leftovers


def test_install_rejects_pe_without_version_resource(tmp_env):
    """PE 头合法但无版本资源 → 拒绝（否则客户端会无限重复下载重启）。"""
    res = clients.install_upgrade_package(_minimal_pe_no_version())
    assert res["ok"] is False
    assert "版本" in res["message"]
    assert clients._client_pkg_info() is None, "被拒绝的包不应留下痕迹"


def test_install_refreshes_cached_pkg_identity(tmp_env):
    """换成另一个包后，面板必须立刻看到新包的摘要（否则会拿旧摘要去展示/比对）。"""
    alt = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
    if not os.path.isfile(alt):
        pytest.skip("缺少备用基准 exe")
    with open(_REAL_EXE, "rb") as f:
        first = f.read()
    with open(alt, "rb") as f:
        second = f.read()
    assert first != second, "两个基准 exe 内容相同，无法验证缓存失效"
    clients.install_upgrade_package(first)
    sha_before = clients._client_pkg_info()["sha256"]
    assert sha_before == hashlib.sha256(first).hexdigest()
    clients.install_upgrade_package(second)
    info = clients._client_pkg_info()
    assert info["sha256"] != sha_before, "安装新包后仍返回旧摘要 —— 缓存没失效"
    assert info["sha256"] == hashlib.sha256(second).hexdigest()
    assert info["size"] == len(second)


# ---------------------------------------------------------------- 清单与裁剪
def test_list_upgrade_packages_shape(tmp_env):
    assert clients.list_upgrade_packages()["current"] is None
    with open(_REAL_EXE, "rb") as f:
        clients.install_upgrade_package(f.read())
    listing = clients.list_upgrade_packages()
    assert listing["current"]["version"].startswith("10.0")
    assert listing["history"] == []
    assert os.path.isdir(listing["dir"])


def test_prune_upgrade_history_keeps_newest(tmp_env):
    """历史归档超过上限时淘汰最旧的，避免磁盘无限增长。"""
    hd = os.path.join(str(tmp_env), "升级包", "历史")
    os.makedirs(hd, exist_ok=True)
    for i in range(15):
        p = os.path.join(hd, "NTPClient_1.0.%d_2026010%d-000000.exe" % (i, i % 10))
        with open(p, "wb") as f:
            f.write(b"MZfake")
        os.utime(p, (time.time() + i, time.time() + i))  # 递增 mtime，保证顺序可预期
    removed = clients._prune_upgrade_history(keep=10)
    assert len(removed) == 5
    assert len(os.listdir(hd)) == 10
    # 最新的一定还在
    assert "NTPClient_1.0.14_20260104-000000.exe" in os.listdir(hd)


# ---------------------------------------------------------------- 灰度下发
def test_rollout_by_ip_list_only_touches_listed(tmp_env):
    with open(_REAL_EXE, "rb") as f:
        clients.install_upgrade_package(f.read())
    ver = clients._client_pkg_info()["version"]
    _add_client("MC-A", "10.0.0.1", "1.0.0")
    _add_client("MC-B", "10.0.0.2", "1.0.0")
    _add_client("MC-C", "10.0.0.3", "1.0.0")
    res = clients.rollout_upgrade(ver, ips=["10.0.0.1", "10.0.0.3"])
    assert res["ok"] is True, res
    assert sorted(res["machines"]) == ["MC-A", "MC-C"]
    rows = dict(storage._db.execute(
        "SELECT machine_code, target_version FROM managed_clients").fetchall())
    assert rows["MC-A"] == ver and rows["MC-C"] == ver
    assert rows["MC-B"] is None, "未列入名单的机器不该被下发"
    st = storage._db.execute(
        "SELECT upgrade_state FROM managed_clients WHERE machine_code='MC-A'").fetchone()
    assert st[0] == "pending"


def test_rollout_percent_is_deterministic(tmp_env):
    """按百分比灰度必须可复现：同一批机器重复调用结果完全一致。"""
    with open(_REAL_EXE, "rb") as f:
        clients.install_upgrade_package(f.read())
    ver = clients._client_pkg_info()["version"]
    for i in range(10):
        _add_client("MC-%02d" % i, "10.0.1.%d" % (i + 1), "1.0.0")
    r1 = clients.rollout_upgrade(ver, percent=30)
    for mc in r1["machines"]:  # 复位，模拟"重新灰度"
        with storage._db_lock:
            storage._db.execute("UPDATE managed_clients SET target_version=NULL WHERE machine_code=?", (mc,))
            storage._db.commit()
    r2 = clients.rollout_upgrade(ver, percent=30)
    assert r1["machines"] == r2["machines"], "灰度批次不可复现，运维无法对账"
    assert len(r1["machines"]) == 3  # 10 台 × 30% = 3


def test_rollout_skips_uptodate_unless_asked(tmp_env):
    with open(_REAL_EXE, "rb") as f:
        clients.install_upgrade_package(f.read())
    ver = clients._client_pkg_info()["version"]
    _add_client("MC-OLD", "10.0.2.1", "1.0.0")
    _add_client("MC-NEW", "10.0.2.2", ver)  # 已在该版本
    r = clients.rollout_upgrade(ver)
    assert r["count"] == 1 and r["machines"] == ["MC-OLD"]
    r2 = clients.rollout_upgrade(ver, include_uptodate=True)
    assert r2["count"] == 2


def test_rollout_refuses_version_not_matching_center_pkg(tmp_env):
    """下发中心没有的版本 = 让全场终端去下载一个不存在的包，必须拒绝。"""
    with open(_REAL_EXE, "rb") as f:
        clients.install_upgrade_package(f.read())
    _add_client("MC-A", "10.0.0.1", "1.0.0")
    res = clients.rollout_upgrade("9.9.9")
    assert res["ok"] is False
    assert res["count"] == 0
    assert storage._db.execute(
        "SELECT target_version FROM managed_clients WHERE machine_code='MC-A'").fetchone()[0] is None


def test_rollout_refuses_when_no_pkg_deployed(tmp_env):
    _add_client("MC-A", "10.0.0.1", "1.0.0")
    res = clients.rollout_upgrade("1.0.0")
    assert res["ok"] is False
    assert "未部署" in res["message"]


# ---------------------------------------------------------------- 路径解析
def test_pkg_dir_abs_resolves_relative_against_base_dir(tmp_env):
    """相对路径必须锚定 BASE_DIR（源码/打包两种形态各自解析），不能落到 CWD。"""
    ns.cfg["client_upgrade_dir"] = "升级包"
    assert clients._pkg_dir_abs() == os.path.join(ns.BASE_DIR, "升级包")
    ns.cfg["client_upgrade_dir"] = str(tmp_env / "abs")
    assert clients._pkg_dir_abs() == str(tmp_env / "abs")
