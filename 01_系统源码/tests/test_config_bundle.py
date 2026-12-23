# -*- coding: utf-8 -*-
"""配置包导出 / 导入 / 诊断包 的真实行为测试。

为什么专门为这三件事建一个测试文件
----------------------------------
v1.2.13 及更早的交付包**缺 `import zipfile`**，而这三个功能（面板上的「导出配置」
「导入配置」「下载诊断包」）共 8 处引用了 zipfile —— 现场表现为点了按钮接口返回 500，
日志里是 `NameError: name 'zipfile' is not defined`。

它之所以能从开发期一路带到客户手里，正是因为**这三个功能一条单测都没有**：
`py_compile` 查不出（语法合法）、导入模块也不报（导入期不执行到那一行），
而所有既有测试都没碰过它们。于是"测试全绿"与"功能全废"同时成立。

本文件的作用就是把这条缺口补上：不但每个功能都要被真的调用一次，还要覆盖
导入路径的关键分支（非 zip / 缺 manifest / schema 不兼容 / 正常往返）。
"""
import io  # 构造内存 zip，避免落盘
import os  # 路径与文件操作
import zipfile  # 读写 zip（被测功能本身也依赖它）

import pytest  # 测试框架

import ntp_server as ns  # 导入被测服务模块
import adminops  # 域模块：符号已从主模块搬到这里
import report  # 域模块：符号已从主模块搬到这里

ZIP_MAGIC = b"PK"  # zip 文件头魔数


# ---------- 导出配置包 ----------

def test_export_zip_is_produced_and_wellformed():
    """导出配置包必须能真的产出 zip，且内含 manifest.json。"""
    data, fname = adminops.build_config_export_zip()
    assert isinstance(data, (bytes, bytearray)) and data[:2] == ZIP_MAGIC, \
        "导出结果不是合法 zip（首字节应为 PK）"
    assert fname.startswith("ntp_config_") and fname.endswith(".zip"), f"文件名异常：{fname}"
    names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
    assert "manifest.json" in names, f"导出包缺少 manifest.json：{sorted(names)}"


def test_export_zip_manifest_matches_current_schema():
    """manifest 里的 schema_hash 必须与当前 _CONFIG_SCHEMA 对得上。

    为什么关键：导入时靠这个 hash 判断"这个包是不是本版本的配置"。若导出时算错，
    同一个版本自己导出的包自己都导不进去（现场表现为"配置备份没用"）。
    """
    import hashlib  # 局部导入，仅本测试用
    import json
    data, _ = adminops.build_config_export_zip()
    manifest = json.loads(zipfile.ZipFile(io.BytesIO(data)).read("manifest.json").decode("utf-8"))
    expect = hashlib.sha256("|".join(sorted(adminops._CONFIG_SCHEMA.keys())).encode()).hexdigest()[:16]
    assert manifest["schema_hash"] == expect, "导出的 schema_hash 与当前 schema 不一致"
    assert manifest["version"] == ns.VERSION, "manifest 版本号与源码 VERSION 不一致"


# ---------- 诊断包 ----------

def test_diagnose_zip_is_produced_and_contains_system_info():
    """诊断包必须能真的产出，且含 system_info.txt（现场排查的最基本信息）。"""
    data, fname = report.build_diagnose_zip()
    assert data[:2] == ZIP_MAGIC, "诊断包不是合法 zip"
    assert fname.endswith(".zip")
    names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
    assert any(n.endswith("system_info.txt") for n in names), \
        f"诊断包缺少 system_info.txt：{sorted(names)}"


# ---------- 导入配置包（四个分支） ----------

def test_import_rejects_non_zip_without_raising():
    """非 zip 数据必须走「友好报错」而不是抛异常。

    这一条就是当初会直接失败的路径：修复前这里抛的是 NameError。
    """
    res = adminops.api_config_import(b"this is definitely not a zip file")
    assert isinstance(res, dict) and res.get("ok") is False, f"非 zip 未被拒绝：{res}"
    assert "error" in res and "zip" in res["error"], f"报错信息不够明确：{res}"


def _make_zip(entries: dict) -> bytes:
    """把 {条目名: 文本} 打包成内存 zip 字节。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries.items():
            zf.writestr(name, text)
    return buf.getvalue()


def test_import_rejects_zip_without_manifest():
    """缺 manifest.json 的 zip 必须被拒绝（无法确认版本兼容）。"""
    data = _make_zip({"config.ini": "[server]\nport = 123\n"})
    res = adminops.api_config_import(data)
    assert res.get("ok") is False and "manifest" in res["error"], f"缺 manifest 未被拦住：{res}"


def test_import_rejects_schema_mismatch():
    """schema_hash 不匹配（跨大版本导入）必须被拒绝，且报错要说清原因。"""
    data = _make_zip({
        "config.ini": "[server]\nport = 123\n",
        "manifest.json": '{"schema_hash": "deadbeefdeadbeef", "version": "0.0.1"}',
    })
    res = adminops.api_config_import(data)
    assert res.get("ok") is False and "不兼容" in res["error"], f"schema 不匹配未被拦住：{res}"


def test_export_then_import_roundtrip(monkeypatch, tmp_path):
    """导出 → 导入完整往返必须成功，并且落盘的配置与原导出内容一致。

    隔离措施（很重要）：
      - `_config_path` 指向临时目录 —— 绝不能改写开发机/交付机上真实的 config.ini；
      - `BASE_DIR` 一并指向临时目录 —— 让 `_backup_config_file` 与 `audit_log`
        的写入也落在临时目录，不在仓库里留下垃圾；
      - 无论成功失败都在 finally 里还原全局 `cfg`（导入流程会 reload 配置，
        否则会污染同一进程里后续的其它测试）。

    刻意**不依赖本机是否存在 config.ini**：先自己造一份"当前配置"再导出，
    这样该用例在任何机器上都会真的执行（早期版本写成"没有源文件就 skip"，
    结果在开发机上永远被跳过 —— 等于没测）。
    """
    original_cfg = dict(ns.cfg)  # 备份内存配置
    dst = tmp_path / "config.ini"
    src_text = b"[server]\nport = 9753\n"  # 假装的"当前配置"
    dst.write_bytes(src_text)

    monkeypatch.setattr(ns, "_config_path", str(dst))
    monkeypatch.setattr(ns, "BASE_DIR", str(tmp_path))
    try:
        data, _ = adminops.build_config_export_zip()  # 导出（读的就是上面那份）
        names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
        assert "config.ini" in names, f"导出包未包含当前配置：{sorted(names)}"

        dst.write_bytes(b"[server]\nport = 1\n")  # 把目标配置"改坏"
        res = adminops.api_config_import(data)  # 再用导出的包恢复
        assert res.get("ok") is True, f"导出→导入往返失败：{res}"
        assert dst.read_bytes() == src_text, "导入后落盘内容与导出内容不一致"

        backups = list((tmp_path / "logs" / "config_backups").glob("config_*.ini"))
        assert backups, "导入未做配置备份（_backup_config_file 未生效，误操作无法回滚）"
    finally:
        ns.cfg.clear()  # 还原全局配置，避免污染同进程的其它测试
        ns.cfg.update(original_cfg)


def test_import_keeps_original_config_when_data_bad(monkeypatch, tmp_path):
    """导入失败时**不得**改动现有 config.ini（"先备份再写、失败即回滚"的承诺）。"""
    dst = tmp_path / "config.ini"
    dst.write_bytes(b"[server]\nport = 9999\n")  # 假装的"现有配置"
    before = dst.read_bytes()
    monkeypatch.setattr(ns, "_config_path", str(dst))
    monkeypatch.setattr(ns, "BASE_DIR", str(tmp_path))

    res = adminops.api_config_import(_make_zip({"config.ini": "[server]\nport = 1\n"}))  # 缺 manifest
    assert res.get("ok") is False
    assert dst.read_bytes() == before, "导入失败却改动了原配置（回滚承诺被破坏）"


# ---------- 当前生效的配置路径（读 / 写 / 备份必须指向同一份文件） ----------

def test_active_config_path_prefers_cli_config(tmp_path, monkeypatch):
    """`--config` 指定的文件必须优先（它就是被加载的那份）。"""
    cli_ini = tmp_path / "cli.ini"
    cli_ini.write_text("[ntp]\nntp_port = 1123\n", encoding="utf-8")
    monkeypatch.setattr(ns, "_config_path", str(cli_ini))
    assert adminops._active_config_path() == str(cli_ini)


def test_active_config_path_falls_back_when_cli_file_missing(tmp_path, monkeypatch):
    """`--config` 指向的文件不存在时退回程序目录下的默认配置（不能返回一个不存在的路径）。"""
    monkeypatch.setattr(ns, "_config_path", str(tmp_path / "nope.ini"))
    expected = os.path.join(ns.BASE_DIR, "config.ini")
    assert adminops._active_config_path() == expected

    monkeypatch.setattr(ns, "_config_path", None)  # 未指定 --config 的情形
    assert adminops._active_config_path() == expected


def test_config_save_writes_to_the_same_file_it_loaded(tmp_path, monkeypatch):
    """真实行为：面板保存配置必须写进 `--config` 指定的那份文件。

    【这条测试守的是什么缺陷】写回处曾硬编码 `BASE_DIR/config.ini`，而加载用
    `--config` 指定的文件 —— 于是用 `--config` 启动时变成"读 A 文件、写 B 文件"：
    面板上明明显示保存成功，重启后按 A 加载，改动凭空消失，**全程零报错**。
    现场只能得出"面板保存不生效"这种无法定位的结论。

    断言分两半，缺一不可：① 指定的文件真的被写进去；② BASE_DIR/config.ini 没被动过。
    只断 ① 的话，一个"两处都写"的实现也能骗过测试。
    """
    cli_ini = tmp_path / "cli.ini"
    cli_ini.write_text("[sync]\nsync_interval = 60\n", encoding="utf-8")
    base_ini = os.path.join(ns.BASE_DIR, "config.ini")
    base_before = os.path.getmtime(base_ini) if os.path.exists(base_ini) else None

    monkeypatch.setattr(ns, "_config_path", str(cli_ini))
    monkeypatch.setattr(ns, "audit_log", lambda *a, **k: None)  # 本项不关心审计落库
    body = dict(ns.DEFAULTS)
    body["log_dir"] = str(tmp_path / "logs")  # 备份目录也隔离到临时目录，不污染工作区
    ns.cfg = body
    try:
        ok, err, _ = adminops.api_config_save({"sync_interval": ["300"]})
        assert ok, f"配置保存失败：{err}"
    finally:
        ns.cfg = dict(ns.DEFAULTS)  # 还原内存配置，避免影响后续用例

    written = cli_ini.read_text(encoding="utf-8")
    assert "sync_interval = 300" in written, \
        f"面板保存的配置没有写进 --config 指定的文件，实际内容：{written!r}"
    base_after = os.path.getmtime(base_ini) if os.path.exists(base_ini) else None
    assert base_after == base_before, \
        "面板保存把配置写进了 BASE_DIR/config.ini（读 A 写 B，重启后改动会凭空消失）"
