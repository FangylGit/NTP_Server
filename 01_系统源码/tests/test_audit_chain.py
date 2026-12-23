# -*- coding: utf-8 -*-
"""审计日志完整性链（防篡改）单元测试（v1.5.0 功能迭代②）。

覆盖的是"看起来有保护、其实没保护"的几种失败形态：
  1) 正常写入 → 校验必须 ok，且**链条数 == 日志条数**（覆盖度不能虚报）；
  2) 改一个字 → 必须报 broken 且指出**是哪一条**（报不出位置等于报不出）；
  3) 删中间一行 → 后续内容整体上移，必须被判定不一致（而不是只报"变短了"）；
  4) 删尾部若干行 → 链比日志长，必须报 truncated；
  5) 直接删掉链文件 → 必须报 unprotected（响亮），而不是含糊的"无异常"；
  6) 链文件中间被插/删行 → 序号错位必须被抓住；
  7) 详情里带换行 → 必须被压平成一行（否则一条记录占两个物理行，
     链与行号错位，verify 会把正常日志误报成"被篡改"）；
  8) 链写入失败 → 绝不能影响审计记录落盘（降级原则）。
"""
import os  # 路径
import sys  # 模块路径

import pytest  # 夹具

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import adminops  # noqa: E402  运维域（审计查询/导出包装）
import ntp_server as ns  # noqa: E402  主模块（audit_log / audit_verify / 完整性链）


@pytest.fixture()
def audit_env(tmp_path):
    """临时 log_dir + 临时 db_path + 干净缓存；用完还原全局（不污染工程目录）。

    db_path 必须一起改：锚点绊线文件落在**数据库所在目录**，
    不改的话会把 `.audit_anchor` 写进工程根目录。
    """
    saved_cfg = ns.cfg
    saved_cache = dict(ns._AUDIT_CHAIN_CACHE)
    ns.cfg = dict(ns.DEFAULTS)
    ns.cfg["log_dir"] = str(tmp_path / "logs")
    ns.cfg["db_path"] = str(tmp_path / "ntp_stats.db")
    os.makedirs(ns.cfg["log_dir"], exist_ok=True)
    ns._AUDIT_CHAIN_CACHE.update({"sig": None, "seq": 0, "offset": None,
                                  "head": ns.hashlib.sha256(ns._AUDIT_CHAIN_SEED).hexdigest()})
    try:
        yield tmp_path
    finally:
        ns.cfg = saved_cfg
        ns._AUDIT_CHAIN_CACHE.clear()
        ns._AUDIT_CHAIN_CACHE.update(saved_cache)


def _write(n, action="修改配置"):
    for i in range(n):
        ns.audit_log(action, "第 %d 条详情" % (i + 1), "10.0.0.%d" % ((i % 250) + 1))


def _log_path(d):
    return os.path.join(str(d), "logs", "audit.log")


def _chain_path(d):
    return os.path.join(str(d), "logs", "audit.chain")


def _rewrite(path, text):
    """按 LF 行尾写回（Windows 上必须显式 newline，否则会引入 CRLF 干扰断言）。"""
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def test_verify_ok_after_normal_writes(audit_env):
    """正常写入后校验通过，且覆盖度必须等于日志条数（不虚报）。"""
    _write(5)
    res = ns.audit_verify()
    assert res["status"] == "ok", res
    assert res["lines"] == 5
    assert res["chained"] == 5
    assert res["first_bad"] is None
    assert len(res["head"]) == 64


def test_verify_missing_when_no_log(audit_env):
    """还没有任何审计记录时是 missing，不是 ok —— 不能把"没有日志"说成"校验通过"。"""
    res = ns.audit_verify()
    assert res["status"] == "missing"
    assert res["lines"] == 0


def test_modified_line_is_detected_with_position(audit_env):
    """改第 3 条的内容 → 必须报 broken，且 first_bad == 3。"""
    _write(5)
    lines = _read(_log_path(audit_env)).splitlines()
    lines[2] = lines[2].replace("第 3 条详情", "第 3 条详情（被人改过）")
    _rewrite(_log_path(audit_env), "\n".join(lines) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "broken", res
    assert res["first_bad"] == 3, res
    assert "被改动" in res["message"]


def test_deleted_middle_line_is_detected(audit_env):
    """删中间一行 → 后续整体上移，不能只报"变短"，必须报内容不符。"""
    _write(5)
    lines = _read(_log_path(audit_env)).splitlines()
    del lines[1]
    _rewrite(_log_path(audit_env), "\n".join(lines) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "broken", res
    assert res["first_bad"] == 2, res


def test_truncated_log_is_detected(audit_env):
    """删掉尾部两行 → 链比日志长，必须报 truncated（这是"删记录"的典型手法）。"""
    _write(5)
    lines = _read(_log_path(audit_env)).splitlines()
    _rewrite(_log_path(audit_env), "\n".join(lines[:3]) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "truncated", res
    assert res["lines"] == 3 and res["chained"] == 5


def test_removed_chain_file_reports_unprotected(audit_env):
    """删掉整个链文件 → 必须是响亮的 unprotected，而不是含糊的通过。"""
    _write(3)
    os.remove(_chain_path(audit_env))
    ns._AUDIT_CHAIN_CACHE.update({"sig": None, "seq": 0, "head": ""})  # 清缓存，避免读到旧链头
    res = ns.audit_verify()
    assert res["status"] == "unprotected", res
    assert res["chained"] == 0 and res["lines"] == 3
    assert "排查" in res["message"]


def test_chain_shorter_than_log_reports_partial(audit_env):
    """链只覆盖一部分（= 链文件被删改）→ partial，并说清覆盖到第几条。

    注意必须在**保留头部行**的前提下截断 —— 头部记着链的起始锚点，
    把头部一起删掉就变成"没有可识别的头部"（另一条状态），测的就不是同一件事了。
    """
    _write(4)
    lines = _read(_chain_path(audit_env)).splitlines()
    header, body = lines[0], lines[1:]
    assert header.startswith("#WIN-NTP-AUDIT-CHAIN"), "链文件缺少头部行：%r" % header
    _rewrite(_chain_path(audit_env), "\n".join([header] + body[:2]) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "partial", res
    assert res["chained"] == 2 and res["lines"] == 4
    assert "2 条" in res["message"]


def test_chain_with_wrong_sequence_is_detected(audit_env):
    """链文件被插入一行（序号错位）→ 必须报 broken，而不是错位后一路"恰好对上"。"""
    _write(3)
    lines = _read(_chain_path(audit_env)).splitlines()
    lines.insert(1, "99 " + "0" * 64)          # 插在头部之后
    _rewrite(_chain_path(audit_env), "\n".join(lines) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "broken", res
    assert res["first_bad"] == 1, res          # 第一条就错位（锚点为 0）
    assert "序号" in res["message"]


def test_upgraded_log_is_not_a_false_alarm(audit_env):
    """**回归防线（v1.5.0 真机走查抓到的假警报）**：现网升级场景不许误报。

    场景：audit.log 里已经有几百条历史记录（本功能还没上线），启用完整性链之后
    新记录才开始上链。如果链按"文件第 1 行"对齐，健康系统会被判成
    "第 1 条记录被改动过" —— 红字假警报。合规功能一旦误报，运维就会不再信它，
    甚至去删掉链文件让红字消失，比没有这个功能更糟。
    正确行为：unprotected_prefix = 历史条数，status = ok。
    """
    # 先造 3 条"启用链之前"的历史记录（直接写文件，模拟旧版本留下的日志）
    hist = ["[2026-09-01 08:00:0%d] [10.0.0.9] 修改配置: 历史记录 %d" % (i, i) for i in range(3)]
    _rewrite(_log_path(audit_env), "\n".join(hist) + "\n")
    assert ns.audit_verify()["status"] == "unprotected", "无链文件时应报未受保护"

    _write(2)                                   # 现在启用链，写 2 条新记录
    res = ns.audit_verify()
    assert res["status"] == "ok", res
    assert res["lines"] == 5 and res["chained"] == 2, res
    assert res["unprotected_prefix"] == 3, "链的起始锚点应为 3（前 3 条是历史记录）"
    assert res["chain_offset"] == 3
    assert "历史记录" in res["message"]

    # 改**未受保护区**的历史行：确实发现不了 —— 链里根本没有这些行的链值。
    # 这是"事后补链"这一方案的能力边界，必须如实承认：所以 verify 才要显式报出
    # unprotected_prefix，让运维一眼看到"前 3 条不受保护、别拿它当证据"，
    # 而不是把 unprotected_prefix 藏起来、让人误以为全都在保护之下。
    lines = _read(_log_path(audit_env)).splitlines()
    lines[0] = lines[0] + "（改）"
    _rewrite(_log_path(audit_env), "\n".join(lines) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "ok", res
    assert res["unprotected_prefix"] == 3, "未受保护的存量条数必须如实报出，不能藏起来"

    # 改受保护区的行（第 4 条 = 索引 3）必须报出来，且位置正确
    _rewrite(_log_path(audit_env), "\n".join(hist) + "\n")
    _write(2)
    lines = _read(_log_path(audit_env)).splitlines()
    lines[3] = lines[3].replace("第 1 条详情", "第 1 条详情（改过）")
    _rewrite(_log_path(audit_env), "\n".join(lines) + "\n")
    res = ns.audit_verify()
    assert res["status"] == "broken" and res["first_bad"] == 4, res


def test_rebuilt_chain_is_detected_by_anchor_tripwire(audit_env):
    """删掉链文件后再产生新记录 → 链会在新位置"无声重建"，必须被锚点绊线抓住。

    这是"把监控拆了"最省事的规避手法：删掉 audit.chain，之后一切看起来正常，
    旧记录的保护被静默洗掉。锚点文件（在数据库目录，不在日志目录）记着初始起点，
    两者不一致即判定链被重建过。
    """
    _write(3)
    assert ns.audit_verify()["status"] == "ok"
    anchor_path = ns._audit_anchor_path()
    assert os.path.exists(anchor_path), "首次建链时必须写下锚点"

    os.remove(_chain_path(audit_env))            # 删掉链文件
    ns._AUDIT_CHAIN_CACHE.update({"sig": None, "seq": 0, "head": "", "offset": None})
    _write(2)                                     # 继续写记录 → 链在新位置重建
    res = ns.audit_verify()
    assert res["status"] == "broken", res
    assert res["anchor_offset"] == 0 and res["chain_offset"] == 3, res
    assert "重新建立" in res["message"]


def test_multiline_detail_is_flattened_to_one_line(audit_env):
    """详情里带换行必须压平：一条调用 = 一个物理行，否则链与行号错位。"""
    ns.audit_log("配置导入", "第一行\n第二行\r\n第三行", "10.0.0.9")
    text = _read(_log_path(audit_env))
    assert text.count("\n") == 1, "一条审计记录占用了多个物理行：%r" % text
    res = ns.audit_verify()
    assert res["status"] == "ok", res
    assert res["lines"] == 1


def test_chain_write_failure_does_not_break_audit_log(audit_env):
    """链写入失败（这里把链路径做成目录）→ 审计记录仍必须落盘，且不抛异常。"""
    os.makedirs(_chain_path(audit_env), exist_ok=True)  # 占位成目录，open(...,"a") 必失败
    ns.audit_log("修改密码", "现场测试", "10.0.0.1")
    assert "修改密码" in _read(_log_path(audit_env)), "链失败连累了审计记录落盘"


def test_query_rows_carry_chain_and_seq(audit_env):
    """审计查询返回的每行都要带 seq 与 chain —— 面板靠它标"该行是否受保护"。"""
    _write(3)
    data = adminops.api_audit_query(limit=10)
    assert data["total"] == 3
    rows = data["rows"]  # 倒序（最新在前）
    assert rows[0]["seq"] == 3 and len(rows[0]["chain"]) == 64
    assert rows[-1]["seq"] == 1
    # 链缺失的行 chain 必须为空串，不能拿别的行顶替
    with open(_chain_path(audit_env), "w", encoding="ascii", newline="\n") as f:
        f.write("")
    ns._AUDIT_CHAIN_CACHE.update({"sig": None, "seq": 0, "head": ""})
    data2 = adminops.api_audit_query(limit=10)
    assert all(r["chain"] == "" for r in data2["rows"])


def test_export_csv_has_chain_column_and_bom(audit_env):
    """导出的 CSV 必须带 BOM（Excel 中文不乱码）与链值列（离线也能自证）。"""
    _write(2)
    raw = adminops.api_audit_export_csv()
    assert raw.startswith(b"\xef\xbb\xbf"), "CSV 缺 BOM，Excel 打开中文会乱码"
    text = raw.decode("utf-8-sig")
    assert "链值(SHA256)" in text
    assert "带链值" in text  # 末尾导出说明行
    # 链值确实写进去了（64 位十六进制）
    assert text.count("\n") >= 3


def test_export_csv_marks_unchained_rows_empty(audit_env):
    """未上链的行，链值列必须留空 —— 不能伪造一个看起来正常的哈希。"""
    _write(2)
    with open(_chain_path(audit_env), "w", encoding="ascii", newline="\n") as f:
        f.write("")
    ns._AUDIT_CHAIN_CACHE.update({"sig": None, "seq": 0, "head": ""})
    text = adminops.api_audit_export_csv().decode("utf-8-sig")
    assert "共 2 条，其中 0 条带链值" in text


def test_verify_reports_file_sizes(audit_env):
    """面板要显示两个文件的字节数与时间 —— 缺任一现场都没法快速判断"是不是被清空了"。"""
    _write(2)
    res = adminops.api_audit_verify()
    assert res["status"] == "ok"
    assert res["file_size"] > 0 and res["chain_file_size"] > 0
    assert res["file_mtime"] and res["chain_file_mtime"]


def test_chain_file_is_lf_only(audit_env):
    """链文件必须是 LF 行尾（Windows 默认会写 CRLF，导致跨平台校验口径不一致）。"""
    _write(2)
    with open(_chain_path(audit_env), "rb") as f:
        raw = f.read()
    assert b"\r\n" not in raw, "链文件含 CRLF"


def test_cache_invalidated_by_external_edit(audit_env):
    """外部改了链文件后，缓存必须失效 —— 否则校验会用旧链头"验证通过"已被改的链。"""
    _write(3)
    before = ns.audit_verify()["head"]
    # 直接改最后一行的链值（模拟伪造），并确保 mtime 变化
    chain = _read(_chain_path(audit_env)).splitlines()
    chain[-1] = "3 " + "f" * 64
    _rewrite(_chain_path(audit_env), "\n".join(chain) + "\n")
    os.utime(_chain_path(audit_env), None)
    res = ns.audit_verify()
    assert res["status"] == "broken", res
    assert res["head"] != before or res["first_bad"] == 3


# ======================================================================
# 静态门禁：所有审计调用必须带来源 IP
# ======================================================================
def test_every_audit_call_records_client_ip():
    """**所有** audit_log 调用都必须带上来源 IP（第 3 个位置参数或 client_ip 关键字）。

    为什么做成静态门禁（v1.5.0 真实缺陷）：
      审计记录的价值 90% 在"谁在什么时候从哪做的"。历史上
      `alarm.set_alarm_silence()` 与 `adminops.api_config_import()` 两处漏传 IP，
      落盘就是 `[-] 告警静默: 静默 60 分钟` —— 而"告警静默"恰恰是能让**全站告警
      集体闭嘴**的操作，出事时却查不出是谁点的、从哪点的。
      这类漏传不会报错、不影响功能，只会在事后追溯时才发现，因此必须静态挡住。
    """
    import ast
    import glob

    missing = []
    for path in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "..", "*.py")):
        path = os.path.abspath(path)
        with open(path, encoding="utf-8") as f:
            try:
                tree = ast.parse(f.read(), path)
            except SyntaxError:
                continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            is_call = (isinstance(fn, ast.Name) and fn.id == "audit_log") or \
                      (isinstance(fn, ast.Attribute) and fn.attr == "audit_log")
            if not is_call:
                continue
            # 定义体本身（def audit_log(...)）不是调用，但 ast.Call 不会命中它
            if len(node.args) >= 3:
                continue
            if any(k.arg == "client_ip" for k in node.keywords):
                continue
            missing.append("%s:%d" % (os.path.basename(path), node.lineno))
    assert not missing, (
        "以下 audit_log 调用没有传来源 IP，审计记录里会变成 `[-]`，事后无法追责：\n  "
        + "\n  ".join(missing)
    )
