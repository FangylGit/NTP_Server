# -*- coding: utf-8 -*-
"""数据库备份/恢复/压缩（P1-7）· 审计日志查询导出（P1-9）· 服务端 OTA（P2-16）单元测试。

覆盖这几件"看着像能用、其实静默出错"的事：
  1) WAL 模式下只拷 ntp.db 会丢最新数据 —— 备份必须走 SQLite 在线备份 API，
     本测试**专门验证"还在 WAL 里的数据"确实进了备份**（这是最容易假成功的一步）；
  2) 恢复必须校验目标文件，**非法文件绝不能覆盖生产库**（否则一次误操作就把整机搞死）；
  3) 恢复必须可回退（自动备份恢复前的库）；
  4) VACUUM 后库仍然可用；
  5) 审计日志是文本文件、只有写入口没有读出口 —— 查询/过滤/导出必须真的能解析历史行；
  6) OTA 替换必须"上传不生效、确认才生效"，且只在"旧进程已退出"的窗口里替换。
"""
import io  # 临时库文件校验
import json  # OTA 待切换信息
import os  # 路径
import sqlite3  # 直接读写临时库
import sys  # 模块路径
import time  # 时间戳

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import adminops  # noqa: E402  运维域（审计查询 / DB API / OTA）
import ntp_server as ns  # noqa: E402  主模块
import storage  # noqa: E402  存储域（DB 备份/恢复/压缩实现体）


@pytest.fixture()
def tmp_env(tmp_path):
    """临时 db_path + 临时 log_dir + 真建库，用完还原全局状态。"""
    saved_cfg = ns.cfg
    saved_db = storage._db
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["db_path"] = str(tmp_path / "ntp.db")
    ns.cfg["log_dir"] = str(tmp_path)  # 绝对路径 → 备份/OA/审计都落在临时目录，不污染工程
    saved_audit_path = adminops._audit_log_path()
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
        ns.cfg = saved_cfg
        # 还原后确认原审计路径仍可解析（避免夹具把状态留脏）
        assert adminops._audit_log_path() is not None
        del saved_audit_path


def _write_rows(n: int, tag: str = "x"):
    """往 requests 表写 n 行（走 storage._db 这个写连接，处于 WAL 模式）。"""
    with storage._db_lock:
        for i in range(n):
            storage._db.execute(
                "INSERT INTO requests (ts, client_ip, client_port, version, mode, offset) "
                "VALUES (?, ?, ?, ?, ?, ?)", (time.time(), "10.0.0.%d" % (i % 250 + 1), 123, 4, 3, 0.0))
        storage._db.commit()


def _count(path: str) -> int:
    c = sqlite3.connect(path)
    try:
        return c.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    finally:
        c.close()


# ======================================================================
# P1-7 数据库备份 / 恢复 / 压缩
# ======================================================================

def test_backup_includes_data_still_in_wal(tmp_env):
    """核心断言：备份必须包含"还留在 WAL 里、尚未 checkpoint"的数据。

    做法：写 50 行但不做 checkpoint（WAL 模式下这些行就在 ntp.db-wal 里），
    然后备份 —— 备份包里必须能数到 50 行。若实现是"直接拷 ntp.db 文件"，
    这里会数到 0（而整个流程不报任何错，只在真正要恢复那天才发现数据缺了一截）。
    """
    _write_rows(50)
    res = storage.db_backup()
    assert res["ok"] is True, res
    assert res["size"] > 0
    assert _count(res["path"]) == 50, "备份未包含 WAL 中的最新数据（很可能是用了文件拷贝）"


def test_backup_keeps_only_n(tmp_env):
    """备份保留份数上限：超出删除最旧，避免吃满现场磁盘。"""
    _write_rows(1)
    paths = []
    for _ in range(3):
        r = storage.db_backup(keep=2)
        assert r["ok"] is True
        paths.append(r["path"])
        time.sleep(1.05)  # 文件名按秒级时间戳，隔开一秒才能产生不同名字
    listed = storage.db_backup_list()
    assert len(listed) == 2, f"应只保留 2 份，实得 {len(listed)}"
    assert listed[0]["name"] >= listed[1]["name"], "备份列表应为时间倒序"


def test_backup_missing_db_is_graceful(tmp_env):
    """库文件不存在时返回 ok=False，不抛异常。"""
    ns.cfg["db_path"] = str(tmp_env / "不存在的库.db")  # 直接指向不存在的路径（避免与句柄占用扯皮）
    r = storage.db_backup()
    assert r["ok"] is False and r["message"]


def test_validate_rejects_non_sqlite(tmp_env):
    """恢复校验：非 SQLite 文件必须被拒（防止把误传的文件覆盖进生产库）。"""
    bogus = tmp_env / "not_a_db.db"
    bogus.write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 100)
    assert storage._validate_db_file(str(bogus)), "PNG 居然通过了校验"


def test_validate_rejects_foreign_sqlite(tmp_env):
    """恢复校验：是 SQLite、但没有本程序的表，同样必须被拒（放在备份目录内以越过路径门槛）。"""
    backup_dir = storage.db_backup_dir()
    os.makedirs(backup_dir, exist_ok=True)
    foreign = os.path.join(backup_dir, "foreign.db")
    c = sqlite3.connect(foreign)
    c.execute("CREATE TABLE unrelated (a INTEGER)")
    c.commit()
    c.close()
    msg = storage._validate_db_file(foreign)
    assert msg and "本程序" in msg, f"外来库未被拒：{msg!r}"


def test_validate_rejects_path_outside_backup_dir(tmp_env):
    """纵深防御（L1）：即便文件是合法 SQLite，只要不在备份目录内就拒绝恢复。"""
    foreign = tmp_env / "tricky.db"
    c = sqlite3.connect(str(foreign))
    c.execute("CREATE TABLE unrelated (a INTEGER)")
    c.commit()
    c.close()
    msg = storage._validate_db_file(str(foreign))
    assert msg and "备份目录" in msg, f"备份目录外文件未被拒：{msg!r}"


def test_restore_refuses_invalid_and_leaves_production_intact(tmp_env):
    """非法文件被拒时，**生产库内容必须一字不动**（这是本测试最重要的一句断言）。"""
    _write_rows(7)
    bogus = tmp_env / "junk.db"
    bogus.write_bytes(b"not a database at all")
    res = storage.db_restore(str(bogus))
    assert res["ok"] is False
    assert _count(ns.cfg["db_path"]) == 7, "拒绝恢复后生产库被动过（危险！）"


def test_restore_roundtrip_and_pre_backup(tmp_env):
    """恢复往返：备份时的 7 行在恢复后回来，恢复后新增的行消失；且自动留了"恢复前"的备份。"""
    _write_rows(7)
    bak = storage.db_backup()
    _write_rows(5)  # 再写 5 行（共 12 行）
    assert _count(ns.cfg["db_path"]) == 12
    res = storage.db_restore(bak["path"])
    assert res["ok"] is True, res
    assert _count(ns.cfg["db_path"]) == 7, "恢复未把库回到备份时点"
    assert res["pre_backup"], "恢复前未自动备份（导致操作不可回退）"
    assert _count(res["pre_backup"]) == 12, "恢复前备份的内容不是恢复前的状态"
    assert len(storage.db_backup_list()) >= 2


def test_vacuum_keeps_db_usable(tmp_env):
    """VACUUM 后：返回 ok、库仍可读写、行数不变。"""
    _write_rows(30)
    r = storage.db_vacuum()
    assert r["ok"] is True, r
    assert r["after"] <= r["before"]
    assert _count(ns.cfg["db_path"]) == 30, "压缩后行数变了（数据被弄丢）"
    _write_rows(1)
    assert _count(ns.cfg["db_path"]) == 31


def test_db_info_shape(tmp_env):
    """db_info 字段形状（面板依赖）。"""
    _write_rows(3)
    info = storage.db_info()
    for k in ("path", "size", "wal_size", "tables", "backup_count", "latest_backup", "backup_dir"):
        assert k in info, f"db_info 缺少 {k}"
    assert info["tables"].get("requests") == 3


# ======================================================================
# P1-9 审计日志查询与导出
# ======================================================================

def _write_audit(lines):
    path = adminops._audit_log_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, "w", encoding="utf-8") as f:
        for ln in lines:
            f.write(ln + "\n")
    return path


def test_audit_parse_line():
    """审计行解析：时间 / IP / 操作 / 详情四段都要能取出来。"""
    r = adminops._parse_audit_line("[2026-09-22 00:31:07] [10.0.0.5] 修改配置: 变更项 [upstream_servers]")
    assert r["ts"] == "2026-09-22 00:31:07"
    assert r["ip"] == "10.0.0.5"
    assert r["action"] == "修改配置"
    assert "upstream_servers" in r["detail"]


def test_audit_parse_line_tolerates_bad_format():
    """格式对不上的历史行也不能丢（整行留痕），且不得抛异常。"""
    r = adminops._parse_audit_line("随便一行没有格式的日志")
    assert r is not None and "随便一行" in r["raw"]
    assert adminops._parse_audit_line("") is None
    assert adminops._parse_audit_line("\n") is None


def test_audit_query_filters_and_order(tmp_env):
    """查询：过滤维度（IP/操作/时间窗/关键词）都要生效，且输出为时间倒序。"""
    _write_audit([
        "[2026-09-20 10:00:00] [10.0.0.1] 修改配置: 变更项 [sync_interval]",
        "[2026-09-21 11:00:00] [10.0.0.2] 修改配置: 变更项 [upstream_servers]",
        "[2026-09-21 12:00:00] [10.0.0.2] 授权激活: 到期 2027-01-01",
        "[2026-09-22 09:00:00] [10.0.0.3] 数据库备份: 备份成功",
    ])
    allrows = adminops.api_audit_query(limit=100)
    assert allrows["total"] == 4
    assert allrows["rows"][0]["ts"] == "2026-09-22 09:00:00", "未按时间倒序（面板要看最新在前）"

    by_ip = adminops.api_audit_query(actor="10.0.0.2")
    assert by_ip["total"] == 2
    by_action = adminops.api_audit_query(action="修改配置")
    assert by_action["total"] == 2
    by_range = adminops.api_audit_query(start="2026-09-21 00:00:00", end="2026-09-21 23:59:59")
    assert by_range["total"] == 2
    by_kw = adminops.api_audit_query(keyword="upstream")
    assert by_kw["total"] == 1
    assert "upstream_servers" in by_kw["rows"][0]["detail"]
    assert adminops.api_audit_actions() == ["修改配置", "授权激活", "数据库备份"]


def test_audit_query_missing_file_is_empty(tmp_env):
    """审计文件不存在时返回空结果而不是抛异常（新装机器上就是这个状态）。"""
    r = adminops.api_audit_query()
    assert r["total"] == 0 and r["rows"] == []


def test_audit_export_csv_has_bom_and_rows(tmp_env):
    """导出 CSV：必须带 UTF-8 BOM（否则 Excel 打开中文乱码），且含表头与数据行。"""
    _write_audit([
        "[2026-09-22 09:00:00] [10.0.0.3] 数据库备份: 备份成功",
        "[2026-09-22 09:05:00] [10.0.0.4] 修改配置: 变更项 [log_level]",
    ])
    data = adminops.api_audit_export_csv()
    assert data.startswith(b"\xef\xbb\xbf"), "CSV 缺少 BOM，Excel 会中文乱码"
    text = data.decode("utf-8-sig")
    assert "时间" in text and "数据库备份" in text and "log_level" in text
    assert text.count("\n") >= 3, "CSV 行数不足"


def test_audit_export_respects_filter(tmp_env):
    """导出遵守与查询相同的过滤条件。"""
    _write_audit([
        "[2026-09-22 09:00:00] [10.0.0.3] 数据库备份: 备份成功",
        "[2026-09-22 09:05:00] [10.0.0.4] 修改配置: 变更项 [log_level]",
    ])
    text = adminops.api_audit_export_csv(action="修改配置").decode("utf-8-sig")
    assert "修改配置" in text and "数据库备份" not in text


# ======================================================================
# P2-16 服务端 OTA
# ======================================================================

def _fake_pe(size: int = 4096) -> bytes:
    """造一个能过 PE 粗校验的假可执行文件（MZ + e_lfanew 处 PE\\0\\0）。"""
    buf = bytearray(b"\x00" * size)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x80).to_bytes(4, "little")
    buf[0x80:0x84] = b"PE\x00\x00"
    return bytes(buf)


def test_looks_like_pe():
    """PE 粗校验：真 PE 通过，文本/短文件/伪造偏移都不通过。"""
    assert adminops._looks_like_pe(_fake_pe()) is True
    assert adminops._looks_like_pe(b"hello world") is False
    assert adminops._looks_like_pe(b"MZ" + b"\x00" * 10) is False
    bad = bytearray(_fake_pe())
    bad[0x80:0x84] = b"XX\x00\x00"
    assert adminops._looks_like_pe(bytes(bad)) is False


def test_safe_filename_strips_paths():
    """上传文件名必须去掉路径成分（防 ../ 目录穿越）。"""
    assert adminops._safe_filename("../../etc/passwd") == "passwd"
    assert adminops._safe_filename("..\\..\\windows\\evil.exe") == "evil.exe"
    assert "/" not in adminops._safe_filename("a/b/c.exe")
    assert adminops._safe_filename("") == "ntp_server_ota.exe"


def test_ota_upload_rejects_invalid(tmp_env):
    """上传校验：空内容 / 非 PE / 超大都必须被拒。"""
    assert adminops.api_ota_upload(b"")["ok"] is False
    assert adminops.api_ota_upload(b"just text")["ok"] is False
    big = b"MZ" + b"\x00" * (adminops._OTA_MAX_BYTES + 10)
    assert adminops.api_ota_upload(big)["ok"] is False


def test_ota_two_step_arming(tmp_env):
    """两步走门禁：只上传不确认 → 重启不替换；确认后才武装替换。"""
    res = adminops.api_ota_upload(_fake_pe(), filename="ntp_server_new.exe", version="1.2.15")
    assert res["ok"] is True, res
    # 未确认：pending 存在但 swap 为空
    st = adminops.ota_status()
    assert st["pending"] is not None
    assert st["pending"]["confirmed"] is False
    assert adminops.ota_pending_swap() is None, "未确认就武装了替换（误传一个包就会换掉生产程序）"
    # 确认
    ap = adminops.api_ota_apply()
    assert ap["ok"] is True, ap
    assert adminops.ota_status()["pending"]["confirmed"] is True
    swap = adminops.ota_pending_swap()
    assert swap is not None and swap["staged"] and swap["target"]
    assert swap["backup"], "OTA 未准备回滚备份路径"


def test_ota_clear(tmp_env):
    """放弃待切换包：清标记且 swap 变空。"""
    adminops.api_ota_upload(_fake_pe(), filename="a.exe")
    adminops.api_ota_apply()
    assert adminops.ota_pending_swap() is not None
    assert adminops.api_ota_clear()["ok"] is True
    assert adminops.ota_pending_swap() is None
    assert adminops.api_ota_clear()["ok"] is False  # 再清一次返回 False，不抛异常


def test_ota_swap_clears_itself_after_applied(tmp_env):
    """自愈：目标文件与暂存包内容一致时（说明已替换过），自动清除标记，避免重复替换。"""
    adminops.api_ota_upload(_fake_pe(), filename="same.exe")
    adminops.api_ota_apply()
    meta_path = adminops._ota_meta_path()
    meta = json.loads(io.open(meta_path, encoding="utf-8").read())
    # 伪造"已替换"：让待切换包指向目标自己，二者 sha256 自然相同
    meta["staged"] = meta["target"]
    meta["staged_sha256"] = adminops._sha256_file(meta["target"])
    io.open(meta_path, "w", encoding="utf-8").write(json.dumps(meta))
    assert adminops.ota_pending_swap() is None, "已生效的包仍会重复替换"
    assert not os.path.exists(meta_path), "生效后未清除标记"


def test_ota_rollback_requires_backup(tmp_env):
    """没有备份时回滚必须明确失败。"""
    r = adminops.api_ota_rollback()
    assert r["ok"] is False and "回滚" in r["message"]


def test_ota_rollback_uses_latest_backup(tmp_env):
    """有备份时回滚：把最新的备份 exe 设为待替换包，且需要确认才生效。"""
    bdir = os.path.join(adminops.ota_dir(), "backup")
    old = os.path.join(bdir, "ntp_server_1.2.14_20260901_000000.exe")
    with open(old, "wb") as f:
        f.write(_fake_pe())
    r = adminops.api_ota_rollback()
    assert r["ok"] is True, r
    assert adminops.ota_status()["pending"]["confirmed"] is False
    adminops.api_ota_apply()
    swap = adminops.ota_pending_swap()
    assert swap is not None and swap["staged"] == old


def test_ota_status_shape(tmp_env):
    """状态字典字段形状（面板依赖）。"""
    st = adminops.ota_status()
    for k in ("current_exe", "current_version", "dir", "pending", "backups"):
        assert k in st
    assert st["current_version"] == ns.VERSION


def test_restart_script_injects_swap_only_when_asked():
    """替换动作只在传来 swap 时注入；不传时输出与历史版本一致（既有重启测试据此守着）。"""
    base = adminops.build_restart_script(1234, r"C:\app\ntp_server.exe", [], r"C:\t\r.ps1",
                                        False, False, r"C:\app", r"C:\t\r.log")
    assert "Copy-Item" not in base, "未启用 OTA 却注入了替换动作（可能误替换程序本体）"
    with_swap = adminops.build_restart_script(
        1234, r"C:\app\ntp_server.exe", [], r"C:\t\r.ps1", False, False, r"C:\app", r"C:\t\r.log",
        swap={"staged": r"C:\app\new.exe", "target": r"C:\app\ntp_server.exe",
              "backup": r"C:\app\old.exe", "version": "1.2.15"})
    assert "Copy-Item" in with_swap
    assert "new.exe" in with_swap and "old.exe" in with_swap
    # 顺序：替换必须发生在"旧进程已退出"之后（否则文件被占用会拷失败）
    assert with_swap.index("旧进程已退出") < with_swap.index("new.exe"), \
        "替换动作出现在旧进程退出之前（Windows 下文件被独占，必然失败）"


def test_restart_script_service_mode_injects_swap_after_stop():
    """服务模式下替换必须插在 Stop-Service 之后（服务停掉文件才解锁）。"""
    body = adminops.build_restart_script(
        1, r"C:\app\ntp_server.exe", [], r"C:\t\r.ps1", True, False, r"C:\app", r"C:\t\r.log",
        swap={"staged": r"C:\app\new.exe", "target": r"C:\app\ntp_server.exe",
              "backup": r"C:\app\old.exe", "version": ""})
    assert "Stop-Service" in body and "Copy-Item" in body
    assert body.index("Stop-Service") < body.index("new.exe") < body.index("Start-Service"), \
        "服务模式下替换位置不对（应在 Stop 与 Start 之间）"
