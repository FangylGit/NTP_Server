# -*- coding: utf-8 -*-
"""操作审计页 + 审计记录防篡改（哈希链）端到端验证（v1.5.0 · 功能迭代② 集成与合规）。

为什么必须真起实例跑一遍（单测盖不住的部分）：
  · 审计记录是**真实管理操作的副产品**，落点分散在 web.py / adminops.py / alarm.py
    十几处调用点上 —— 单测里没有这些调用点，链路改断了它也不会响；
  · 完整性链的价值在于"**改过就能查出来**"，这件事只有真的去改文件才算验证过：
    在内存里构造一个坏链，验证的是"算法能算出差值"，不是"现场改文件会被发现"；
  · 面板是构建期注入到 _frontend_gen.py 再下发的，只有真实 GET / 才能确认
    新页面真的到了浏览器手里（改 HTML 忘重新生成时，单测全绿但页面是旧的）。

跑法：
    cd 代码 && python e2e/e2e_audit_compliance.py

形态说明：**只跑源码模式**。本轮改的是尚未发版的源码，release/ 下最新交付包
（1.4.x）里没有操作审计页与完整性链 —— 拿它跑 exe 模式只会得到"接口 404"的假失败。
严格按项目纪律：**发版 1.5.0 之后必须补跑 exe 形态**（届时给本脚本加 E2E_EXE=1 分支）。

安全：clock_source=local + --test（内部把 clock_step_threshold 设为 1e9），
全程**绝不校正本机时钟**；log_dir / db_path 都指向 build/ 下的临时目录，
篡改测试也只动这个临时目录里的文件。
"""
import http.cookiejar
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：check/jget/jpost/login/wait_for/do_http 单一真源（脚本只保留一行 shim）

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CODE = os.path.join(ROOT, "01_系统源码")
E2E_DIR = os.path.join(ROOT, "build", "_e2e_audit")
PY = sys.executable

HTTP_PORT = 28111
NTP_PORT = 19151
BASE = "http://127.0.0.1:%d" % HTTP_PORT
ADMIN_PW = "E2eAudit_2026"
VIEWER_PW = "E2eViewer_2026"
VIEWER = "e2eviewer"

PASS, FAIL = [], []


def check(name, ok, detail=""):
    return _common.check(name, ok, detail, (PASS, FAIL))


# ====================== HTTP 工具 ======================
def do_http(method, path, opener, data=None, ctype=None, timeout=10):
    # 本脚本历史约定 do_http 返回 2 元组 (status, body)；_common 统一返回 3 元组，这里适配
    st, body, _ = _common.do_http(method, path, opener, BASE, data, ctype, timeout)
    return st, body


def jget(opener, path):
    return _common.jget(opener, path, BASE)


def jpost(opener, path, params):
    return _common.jpost(opener, path, params, BASE)


def login(user, pw):
    return _common.login(BASE, user, pw)


def wait_for(pred, timeout, interval=0.6, desc=""):
    return _common.wait_for(pred, timeout, interval, desc)


def _port_ok(opener):
    try:
        st, _ = do_http("GET", "/api/status", opener, timeout=3)
        return True          # 401/403 也算"在线"：服务已监听，只是没会话
    except Exception:
        return False


# ====================== 环境准备 ======================
def prepare():
    if os.path.isdir(E2E_DIR):
        shutil.rmtree(E2E_DIR, ignore_errors=True)
    os.makedirs(E2E_DIR)
    log_dir = os.path.join(E2E_DIR, "logs")
    os.makedirs(log_dir, exist_ok=True)
    # db_path 刻意放在 logs/ 的**上一级**，与生产部署一致（BASE_DIR/ntp_stats.db 与
    # BASE_DIR/logs/）。锚点绊线落在数据库目录，若两者同级，"日志目录被整目录清掉"
    # 这条最常见的规避路径就测不出来。
    db_path = os.path.join(E2E_DIR, "ntp_stats.db")
    cfg = os.path.join(E2E_DIR, "config.ini")
    # 审计链路不需要上游参与，但要有一个合法的上游地址以免启动自检抱怨
    with open(cfg, "w", encoding="utf-8", newline="\n") as f:
        f.write("""[server]
ntp_port = {ntp}
http_port = {http}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = local
upstream_servers = 127.0.0.1:{up}

[sync]
clock_source = local
upstream_servers = 127.0.0.1:{up}
sync_interval = 30
sync_samples = 1
sync_timeout = 1.2
max_accept_offset = 1.0
holdover_enabled = false
tamper_check_enabled = false
clock_slew_enabled = false

[storage]
log_dir = {logs}
db_path = {db}
log_retention_days = 30
max_log_rows = 0

[logging]
log_level = INFO
log_eventlog = false

[alarm]
sync_fail_threshold = 99
offset_threshold_ms = 0
# [alarm] 段 INI 键不带 alarm_ 前缀（见 config.py 映射）；本用例不写告警文件，
# 但仍须用正确的键名 file，否则会回退到默认 logs/alarm.log 污染生产日志。
file =
webhook =
dedup_minutes = 0

[auth]
admin_user = admin
admin_password = {pw}
""".format(ntp=NTP_PORT, http=HTTP_PORT, up=19152, logs=log_dir,
           db=db_path, pw=ADMIN_PW))
    return cfg, log_dir


def start_server(cfg):
    return subprocess.Popen(
        [PY, "-u", os.path.join(CODE, "ntp_server.py"), "--test", "--no-license-check",
         "--config", cfg, "--http-port", str(HTTP_PORT), "--ntp-port", str(NTP_PORT)],
        cwd=CODE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def stop_server(proc):
    try:
        proc.terminate()
        proc.wait(timeout=8)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _read(p):
    with open(p, "r", encoding="utf-8") as f:
        return f.read()


def _write(p, text):
    with open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _snapshot(d):
    """记录日志目录里审计相关文件的内容，篡改测试后还原。"""
    out = {}
    for n in ("audit.log", "audit.chain"):
        p = os.path.join(d, n)
        out[n] = _read(p) if os.path.exists(p) else None
    return out


def _restore(d, snap):
    for n, text in snap.items():
        p = os.path.join(d, n)
        if text is None:
            if os.path.exists(p):
                os.remove(p)
        else:
            _write(p, text)


# ====================== 主流程 ======================
def main():
    cfg, log_dir = prepare()
    proc = start_server(cfg)
    try:
        probe = urllib.request.build_opener()
        ok, _ = wait_for(lambda: _port_ok(probe), 30)
        if not check("服务已启动", ok, "HTTP 端口未就绪"):
            return

        op, st, d = login("admin", ADMIN_PW)
        if not check("管理员登录", st == 200, "status=%s %s" % (st, d)):
            return

        # ============ 一、真实管理操作必须留下审计记录 ============
        print("\n一、真实链路：管理操作 → 审计记录落盘")
        # 1) 改配置（走 adminops.api_config_set，是审计量最大的调用点）
        st1, r1 = jpost(op, "/api/config", {"sync_interval": "31"})
        check("修改配置接口返回成功", st1 == 200 and r1.get("ok") is not False,
              "status=%s %s" % (st1, r1))
        # 2) 告警静默（走 alarm.py 里的 audit_log 调用点）
        st2, r2 = jpost(op, "/api/alarm-silence", {"minutes": "5", "reason": "E2E 验证"})
        check("告警静默接口返回成功", st2 == 200, "status=%s %s" % (st2, r2))
        # 3) 导出审计日志（这条审计本身也会被记进审计 —— 自引用是要验证的边界）
        st3, raw3 = do_http("GET", "/api/audit/export", op)
        check("导出接口返回 CSV", st3 == 200 and raw3.startswith(b"\xef\xbb\xbf"),
              "status=%s len=%d" % (st3, len(raw3)))

        st, q = jget(op, "/api/audit?limit=200")
        rows = q.get("rows") or []
        actions = [r.get("action") for r in rows]
        check("审计查询可访问", st == 200 and q.get("total", 0) >= 3,
              "status=%s total=%s" % (st, q.get("total")))
        check("「修改配置」已留痕", "修改配置" in actions, "实际动作：%s" % actions)
        check("「告警静默」已留痕", "告警静默" in actions, "实际动作：%s" % actions)
        check("「审计日志导出」已留痕（自引用记录）", "审计日志导出" in actions, "实际动作：%s" % actions)
        check("查询结果带序号与链值", bool(rows) and rows[0].get("seq") and len(rows[0].get("chain") or "") == 64,
              "seq=%s chain=%s" % (rows[0].get("seq") if rows else None,
                                   (rows[0].get("chain") or "")[:12] if rows else None))
        check("输出为时间倒序（最新在前）", bool(rows) and rows[0]["seq"] >= rows[-1]["seq"],
              "首=%s 末=%s" % (rows[0].get("seq") if rows else None,
                              rows[-1].get("seq") if rows else None))

        # ============ 二、筛选与分页（面板控件逐一对应）============
        print("\n二、筛选与分页")
        st, a = jget(op, "/api/audit/actions")
        acts = a.get("actions") or []
        check("操作类型清单可用", st == 200 and "修改配置" in acts, "actions=%s" % acts)

        st, by_action = jget(op, "/api/audit?action=%s" % urllib.parse.quote("修改配置"))
        check("按操作类型筛选", by_action.get("total", 0) >= 1
              and all(r["action"] == "修改配置" for r in by_action.get("rows") or []),
              "total=%s" % by_action.get("total"))

        st, by_kw = jget(op, "/api/audit?q=E2E")
        check("按关键词筛选", by_kw.get("total", 0) >= 1,
              "total=%s（应命中「E2E 验证」那条静默记录）" % by_kw.get("total"))

        st, by_ip = jget(op, "/api/audit?actor=127.0.0")
        check("按来源 IP 筛选", by_ip.get("total", 0) >= 3, "total=%s" % by_ip.get("total"))

        # 时间窗：用"今天"作为范围，必须能筛到刚产生的记录
        # （这条最容易静默失效：格式对不上时后端会返回 0 条，看起来像"这段时间确实没操作"）
        # 注意时间戳里的空格必须 URL 编码 —— 带裸空格的 URL 会被 http.client
        # 直接判为非法（InvalidURL），脚本自己先崩，就测不到任何东西。
        today = time.strftime("%Y-%m-%d")
        win = urllib.parse.urlencode({"start": "%s 00:00:00" % today,
                                      "end": "%s 23:59:59" % today})
        st, in_range = jget(op, "/api/audit?" + win)
        check("按时间窗筛选（当天）", in_range.get("total", 0) >= 3,
              "total=%s today=%s" % (in_range.get("total"), today))
        out = urllib.parse.urlencode({"start": "1999-01-01 00:00:00",
                                      "end": "1999-01-02 00:00:00"})
        st, out_range = jget(op, "/api/audit?" + out)
        check("时间窗能排除（不会返回全部）", out_range.get("total", 0) == 0,
              "total=%s" % out_range.get("total"))

        st, p1 = jget(op, "/api/audit?limit=1&offset=0")
        st, p2 = jget(op, "/api/audit?limit=1&offset=1")
        check("分页：offset 生效且 total 为过滤后总数",
              len(p1.get("rows") or []) == 1 and len(p2.get("rows") or []) == 1
              and p1["rows"][0]["seq"] != p2["rows"][0]["seq"]
              and p1.get("total") == p2.get("total") and p1.get("total", 0) >= 2,
              "p1=%s p2=%s total=%s" % (p1["rows"][0]["seq"] if p1.get("rows") else None,
                                        p2["rows"][0]["seq"] if p2.get("rows") else None,
                                        p1.get("total")))

        # ============ 三、导出与筛选一致 ============
        print("\n三、导出与筛选一致")
        st, csv_all = do_http("GET", "/api/audit/export", op)
        text_all = csv_all.decode("utf-8-sig")
        check("CSV 含链值列与序号列", "链值(SHA256)" in text_all and "序号" in text_all, "")
        check("CSV 含导出说明行", "带链值" in text_all, "")
        st, csv_cfg = do_http("GET", "/api/audit/export?action=%s" % urllib.parse.quote("修改配置"), op)
        text_cfg = csv_cfg.decode("utf-8-sig")
        check("导出遵守筛选（只含所筛动作）",
              "修改配置" in text_cfg and "告警静默" not in text_cfg, "")
        # 导出行数必须与查询 total 对齐（同一套过滤逻辑，不允许两处实现）
        csv_lines = [ln for ln in text_cfg.splitlines() if ln.strip()]
        st, q_cfg = jget(op, "/api/audit?action=%s" % urllib.parse.quote("修改配置"))
        check("导出行数与查询 total 一致",
              len(csv_lines) == q_cfg.get("total", 0) + 2,   # +表头 +说明行
              "CSV 非空行=%d（=表头+数据+说明）, total=%d" % (len(csv_lines), q_cfg.get("total")))

        # ============ 四、完整性校验（正常态）============
        print("\n四、完整性校验（正常态）")
        st, v = jget(op, "/api/audit/verify")
        check("校验接口可访问", st == 200, "status=%s" % st)
        check("正常态判定为 ok", v.get("status") == "ok", "status=%s msg=%s" % (v.get("status"), v.get("message")))
        check("覆盖度等于记录数（不虚报）", v.get("chained") == v.get("lines") and v.get("lines", 0) >= 3,
              "lines=%s chained=%s" % (v.get("lines"), v.get("chained")))
        check("链头为完整 SHA256", len(v.get("head") or "") == 64, "head=%s" % v.get("head"))
        check("报出两个文件的字节数与时间",
              v.get("file_size", 0) > 0 and v.get("chain_file_size", 0) > 0
              and bool(v.get("file_mtime")) and bool(v.get("chain_file_mtime")), "")
        check("链文件落在日志目录内", v.get("chain_file", "").startswith(log_dir),
              "chain_file=%s" % v.get("chain_file"))
        check("链的起始锚点为 0（全新实例，全部记录都在保护内）",
              v.get("chain_offset") == 0 and v.get("unprotected_prefix") == 0,
              "chain_offset=%s prefix=%s" % (v.get("chain_offset"), v.get("unprotected_prefix")))
        anchor_path = v.get("anchor_file") or ""
        check("锚点绊线文件已落盘且不在日志目录内",
              bool(anchor_path) and os.path.exists(anchor_path)
              and os.path.dirname(anchor_path) != log_dir,
              "anchor=%s" % anchor_path)

        # ============ 五、篡改检测（真改文件）============
        print("\n五、篡改检测（真的去改文件，不是构造坏链）")
        snap = _snapshot(log_dir)
        log_path = os.path.join(log_dir, "audit.log")
        chain_path = os.path.join(log_dir, "audit.chain")
        lines = _read(log_path).splitlines()

        # 5.1 改一条记录的内容
        lines2 = list(lines)
        lines2[0] = lines2[0].replace(":", "：", 1) + "（被人改过）"
        _write(log_path, "\n".join(lines2) + "\n")
        time.sleep(0.05)                       # 确保 mtime 变化，缓存失效
        st, v1 = jget(op, "/api/audit/verify")
        check("改内容 → 判定 broken", v1.get("status") == "broken", "status=%s" % v1.get("status"))
        check("指出被改的是第 1 条", v1.get("first_bad") == 1, "first_bad=%s" % v1.get("first_bad"))

        # 5.2 删中间一行
        lines3 = list(lines)
        del lines3[0]
        _write(log_path, "\n".join(lines3) + "\n")
        time.sleep(0.05)
        st, v2 = jget(op, "/api/audit/verify")
        check("删记录 → 判定 broken", v2.get("status") == "broken", "status=%s" % v2.get("status"))

        # 5.3 截断日志尾部（链比日志长）
        _write(log_path, "\n".join(lines[:-1]) + "\n")
        time.sleep(0.05)
        st, v3 = jget(op, "/api/audit/verify")
        check("截断尾部 → 判定 truncated", v3.get("status") == "truncated",
              "status=%s msg=%s" % (v3.get("status"), v3.get("message")))

        # 5.4 删掉整个链文件（"把监控拆了"是最典型的规避手法）
        _restore(log_dir, snap)
        os.remove(chain_path)
        time.sleep(0.05)
        st, v4 = jget(op, "/api/audit/verify")
        check("删链文件 → 判定 unprotected", v4.get("status") == "unprotected",
              "status=%s" % v4.get("status"))
        check("unprotected 提示里给出排查方向", "排查" in (v4.get("message") or ""),
              "msg=%s" % v4.get("message"))

        _restore(log_dir, snap)
        time.sleep(0.05)
        st, v5 = jget(op, "/api/audit/verify")
        check("还原文件后恢复 ok（校验不是一次性的）", v5.get("status") == "ok",
              "status=%s" % v5.get("status"))

        # ============ 六、权限与鉴权 ============
        print("\n六、权限与鉴权")
        st, _ = do_http("GET", "/api/audit", urllib.request.build_opener())
        check("未登录访问审计 → 401", st == 401, "status=%s" % st)
        st, _ = do_http("GET", "/api/audit/verify", urllib.request.build_opener())
        check("未登录访问完整性校验 → 401", st == 401, "status=%s" % st)

        st, cu = jpost(op, "/api/users", {"action": "create", "username": VIEWER,
                                          "password": VIEWER_PW, "role": "viewer"})
        vop, st_v, d_v = login(VIEWER, VIEWER_PW)
        if check("已创建只读账号并登录",
                 st_v == 200 and (cu or {}).get("ok") is not False,
                 "create=%s login=%s %s" % (cu, st_v, d_v)):
            st, _ = do_http("GET", "/api/audit", vop)
            check("只读账号访问审计列表 → 403", st == 403, "status=%s" % st)
            st, _ = do_http("GET", "/api/audit/export", vop)
            check("只读账号导出审计 → 403", st == 403, "status=%s" % st)
            st, _ = do_http("GET", "/api/audit/verify", vop)
            check("只读账号完整性校验 → 403", st == 403, "status=%s" % st)

        # ============ 七、面板下发 ============
        print("\n七、面板下发（构建期注入的页面是否真的到了浏览器手里）")
        st, html = do_http("GET", "/", op)
        page = html.decode("utf-8", "replace")
        check("面板主页可访问", st == 200 and len(page) > 100000, "status=%s len=%d" % (st, len(page)))
        check("新页面已下发（操作审计面板）", 'id="panel-op-audit"' in page, "")
        check("侧边栏入口已下发", 'data-tab="op-audit"' in page, "")
        check("完整性校验调用已下发", "/api/audit/verify" in page, "")
        check("导出的链值列说明已下发", "链值" in page, "")
        check("页面无未替换的模板占位符", "{{" not in page.replace("{{DEFAULT_CRED_HINT}}", ""), "")

        # ============ 汇总 ============
        print("\n" + "=" * 62)
        print("通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
        if FAIL:
            print("失败项：")
            for n in FAIL:
                print("  · %s" % n)
        print("=" * 62)
        return 1 if FAIL else 0
    finally:
        stop_server(proc)


if __name__ == "__main__":
    sys.exit(main())
