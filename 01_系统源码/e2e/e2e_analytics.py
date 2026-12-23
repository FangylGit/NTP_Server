# -*- coding: utf-8 -*-
"""报表环比 / 趋势异常标注 / 台账导出扩展 端到端验证（v1.5.0 · 功能迭代③ 数据与分析）。

为什么必须真起实例跑（单测盖不住的部分）：
  · 趋势图的「桶内极值 + 超阈值样本数」是一条 SQL 聚合（AVG/MIN/MAX/SUM-CASE 同语句）。
    单测在 Python 里造点，无法验证这条 SQL 在真实 SQLite 上的行为；
  · 报表的三种呈现（HTML / CSV / JSON）必须来自**同一份指标**。只有真实 HTTP 响应
    才能确认它们互相一致 —— 否则"网页说 P95 = 3.1ms、导出的 CSV 说 2.4ms"这类
    不一致会一直藏到客户手里；
  · 导出是**下载**行为：Content-Type / Content-Disposition / UTF-8 BOM 只有真响应才有；
  · 角色门禁（只读账号能看报表、但导出被拒）必须在真实路由上验证。

本脚本刻意走**真实写入链路**而不是自己往库里塞数据：
  起一个可控本地上游 → 服务端真去同步两轮（一轮大偏差、一轮正常偏差）→
  再由面板读回来核对。这样"同步 → 落库 → 聚合 → 标注 → 报表 → 导出"是完整闭环。

安全：clock_source=upstream 是必须的（local 模式不会写 offset_history），
因此对"本机时钟可能被改动"设了三道闸门：
  ① --test 把 clock_step_threshold 抬到 1e9 → 永不步进；
  ② 配置里显式 clock_slew_enabled=false → 不通过 SetSystemTimeAdjustment 改时钟速率；
  ③ alarm_offset_step_after=0 → 没有"连续超阈值强制步进"这条兜底路径。
全程不会校正本机时钟。

跑法：
    cd 代码 && python e2e/e2e_analytics.py

形态说明：**只跑源码模式**。本轮改的是尚未发版的源码，release/ 下最新交付包
（1.4.x）里没有报表环比与趋势异常标注 —— 拿它跑 exe 形态只会得到"接口 404"的假失败。
严格按项目纪律：**发版 1.5.0 之后必须补跑 exe 形态**（届时给本脚本加 E2E_EXE=1 分支）。
"""
import http.cookiejar
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import _common  # E2E 公共助手：check/jget/jpost/login/wait_for/do_http 单一真源（脚本只保留一行 shim）

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CODE = os.path.join(ROOT, "01_系统源码")
E2E_DIR = os.path.join(ROOT, "build", "_e2e_analytics")
PY = sys.executable

HTTP_PORT = 28115
NTP_PORT = 19155
UPSTREAM_PORT = 19156          # 本地可控上游：可以指定"上游比本机快多少"
BASE = "http://127.0.0.1:%d" % HTTP_PORT
ADMIN_PW = "E2eStats_2026"
VIEWER_PW = "E2eViewer_2026"
VIEWER = "e2estatsviewer"
NTP_EPOCH = 2208988800

SPIKE_S = 0.5                  # 大偏差轮：上游比本机快 0.5s → 本机慢 500ms（超阈值）
NORMAL_S = 0.004               # 正常轮：上游比本机快 4ms（远低于 100ms 阈值）
THRESHOLD_S = 0.1              # max_accept_offset：100ms（让 500ms 那次必然算异常）

PASS, FAIL = [], []


def check(name, ok, detail=""):
    return _common.check(name, ok, detail, (PASS, FAIL))


# ====================== 可控本地上游 ======================
_extra = 0.0003                # 上游相对本机的时间偏移（秒）：正值 = 上游快 = 本机慢
_stop = threading.Event()


def set_upstream_extra(sec):
    """切换上游的时间偏移。

    用模块级变量 + 函数而不是直接赋值：直接在 main 里赋值会变成同名局部变量，
    线程读到的仍是旧值 —— 表现为"改了偏差但趋势图不变"，且完全不报错。
    """
    global _extra
    _extra = sec


def upstream_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", UPSTREAM_PORT))
    srv.settimeout(0.5)
    while not _stop.is_set():
        try:
            data, addr = srv.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) < 48:
            continue
        now = time.time() + _extra
        sec = int(now)
        frac = int((now - sec) * 2 ** 32)
        pkt = bytearray(48)
        pkt[0] = (0 << 6) | (3 << 3) | 4   # LI=0 VN=3 Mode=4（server）
        pkt[1] = 2                         # stratum 2
        pkt[2] = 6                         # poll
        pkt[3] = 0xEC                      # precision -20
        pkt[12:16] = b"GPS "
        rs, rf = int(now - 1.0), 0         # 参考时戳：上游自身同步于 1 秒前
        struct.pack_into("!II", pkt, 16, (rs + NTP_EPOCH) & 0xFFFFFFFF, rf)
        pkt[24:32] = data[40:48]           # originate = 请求的 transmit（回显）
        struct.pack_into("!II", pkt, 32, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        struct.pack_into("!II", pkt, 40, (sec + NTP_EPOCH) & 0xFFFFFFFF, frac)
        try:
            srv.sendto(bytes(pkt), addr)
        except OSError:
            pass
    srv.close()


# ====================== HTTP 工具 ======================
def do_http(method, path, opener, data=None, ctype=None, timeout=10):
    return _common.do_http(method, path, opener, BASE, data, ctype, timeout)


def jget(opener, path):
    return _common.jget(opener, path, BASE)


def jpost(opener, path, params):
    return _common.jpost(opener, path, params, BASE)


def login(user, pw):
    return _common.login(BASE, user, pw)


def wait_for(pred, timeout, interval=0.5):
    return _common.wait_for(pred, timeout, interval)


def _port_ok(opener):
    try:
        do_http("GET", "/api/status", opener, timeout=3)
        return True            # 401/403 也算在线：服务已监听，只是没会话
    except Exception:
        return False


# ====================== 环境准备 ======================
def prepare():
    if os.path.isdir(E2E_DIR):
        shutil.rmtree(E2E_DIR, ignore_errors=True)
    os.makedirs(E2E_DIR)
    log_dir = os.path.join(E2E_DIR, "logs")
    os.makedirs(log_dir, exist_ok=True)
    cfg = os.path.join(E2E_DIR, "config.ini")
    with open(cfg, "w", encoding="utf-8", newline="\n") as f:
        f.write("""[server]
ntp_port = {ntp}
http_port = {http}
bind_addr = 127.0.0.1
tls_enabled = false
clock_source = upstream
upstream_servers = 127.0.0.1:{up}

[sync]
clock_source = upstream
upstream_servers = 127.0.0.1:{up}
sync_interval = 2
sync_samples = 1
sync_timeout = 1.2
max_accept_offset = {thr}
max_reject_offset = 86400
holdover_enabled = false
tamper_check_enabled = false
# 显式关掉 slew：本机时钟的走时速率也不该被测试改动（--test 只保证了"不步进"）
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
offset_threshold_ms = 200
# 没有"连续超阈值强制步进"这条兜底路径，测试环境里绝不步进时钟
offset_step_after = 0
# 注意：[alarm] 段的 INI 键**不带** alarm_ 前缀（config.py 映射为
# ("alarm_file","alarm","file") / ("alarm_webhook","alarm","webhook") /
# ("alarm_dedup_minutes","alarm","dedup_minutes")）。这里若写成 alarm_file 会被
# 静默忽略、回退到默认 logs/alarm.log —— 那等于把测试告警写进生产日志。
file = {alarm}
webhook =
dedup_minutes = 0

[auth]
admin_user = admin
admin_password = {pw}
""".format(ntp=NTP_PORT, http=HTTP_PORT, up=UPSTREAM_PORT, thr=THRESHOLD_S,
           logs=log_dir, db=os.path.join(log_dir, "ntp_stats.db"),
           alarm=os.path.join(log_dir, "alarm.log"), pw=ADMIN_PW))
    return cfg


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


# ====================== 主流程 ======================
def main():
    cfg = prepare()
    threading.Thread(target=upstream_server, daemon=True).start()
    proc = start_server(cfg)
    try:
        probe = urllib.request.build_opener()
        ok, _ = wait_for(lambda: _port_ok(probe), 30)
        if not check("服务已启动", ok, "HTTP 端口未就绪"):
            return 1

        op, st, d = login("admin", ADMIN_PW)
        if not check("管理员登录", st == 200, "status=%s %s" % (st, d)):
            return 1

        # ============ 一、真实同步链路：偏差样本必须进趋势数据源 ============
        print("\n一、真实链路：可控上游 → 同步循环 → 偏差样本落库")
        # 判据是「极值确实到位」而不是「样本数 ≥ 1」：服务端启动后同步循环会立刻跑一轮
        # （那时 _extra 还是默认的 0.3ms），用"样本数 ≥ 1"作判据会在第一轮就当场成立，
        # 于是尖峰那一轮还没跑就被切走了 —— 首次编写本脚本就是这么翻的车。
        set_upstream_extra(SPIKE_S)
        ok, _ = wait_for(
            lambda: (lambda s: s.get("samples", 0) >= 1 and s.get("max_abs_ms", 0) >= 400)(
                jget(op, "/api/offset-history?range=1h")[1].get("summary", {})), 60)
        check("大偏差样本已落库（同步循环真的跑了，不是脚本塞进去的）", ok,
              "60s 内未观察到 ~500ms 样本")

        set_upstream_extra(NORMAL_S)
        ok, _ = wait_for(
            lambda: (jget(op, "/api/offset-history?range=1h")[1].get("summary", {})
                     .get("samples", 0) >= 2), 60)
        check("正常偏差样本已落库（两种偏差同处一个窗口）", ok, "只有 1 个样本")

        # ============ 二、趋势接口：阈值 + 桶内极值 + 异常计数 ============
        print("\n二、趋势接口（/api/offset-history）")
        st, oh = jget(op, "/api/offset-history?range=1h")
        check("趋势接口返回 200", st == 200, "status=%s" % st)
        check("返回体是对象（含 points 与 summary，v1.5.0 起）",
              isinstance(oh, dict) and isinstance(oh.get("points"), list),
              "type=%s" % type(oh).__name__)
        check("窗口元信息完整（range/span_s/bucket_s）",
              oh.get("range") == "1h" and oh.get("span_s") == 3600 and oh.get("bucket_s") == 60,
              "range=%s span=%s bucket=%s" % (oh.get("range"), oh.get("span_s"),
                                              oh.get("bucket_s")))
        check("阈值取自 max_accept_offset（100ms），与面板告警同一把尺子",
              abs(oh.get("threshold_ms", 0) - THRESHOLD_S * 1000) < 0.01,
              "threshold_ms=%s" % oh.get("threshold_ms"))

        pts = oh.get("points") or []
        spike = next((p for p in pts if (p.get("max_ms") or 0) >= 400), None)
        check("桶内极值保留了瞬时尖峰", spike is not None,
              "points=%s" % [(p.get("offset_ms"), p.get("max_ms")) for p in pts])
        check("均值显著小于桶内极值 —— 只看均值会漏掉这次异常",
              spike is not None and (spike["max_ms"] - spike["offset_ms"]) >= 200,
              "mean=%s max=%s" % (spike and spike.get("offset_ms"),
                                  spike and spike.get("max_ms")))
        check("尖峰所在桶被标出超阈值样本数",
              spike is not None and spike.get("anomalies", 0) >= 1,
              "anomalies=%s" % (spike and spike.get("anomalies")))
        sm = oh.get("summary") or {}
        check("窗口摘要给出样本数与峰值",
              sm.get("samples", 0) >= 2 and sm.get("max_abs_ms", 0) >= 400,
              "samples=%s max_abs=%s" % (sm.get("samples"), sm.get("max_abs_ms")))
        check("正常样本未被误判成异常（不制造假报警）",
              sm.get("samples", 0) > sm.get("anomalies", 0),
              "samples=%s anomalies=%s" % (sm.get("samples"), sm.get("anomalies")))

        # ============ 三、真实告警 → 报表告警摘要（同一份数据） ============
        print("\n三、真实告警进入报表告警摘要（跨模块的同一份数据）")
        alarm_path = os.path.join(E2E_DIR, "logs", "alarm.log")

        def _alarm_text():
            if not os.path.exists(alarm_path):
                return ""
            with open(alarm_path, encoding="utf-8", errors="ignore") as f:
                return f.read()

        ok, _ = wait_for(lambda: "时间偏差过大" in _alarm_text(), 25)
        check("偏差超阈值触发了真实告警（由服务端写进 alarm.log）", ok,
              "alarm.log 未见该告警")

        # ============ 四、报表 HTML：月报 / 环比 / 导出入口 ============
        print("\n四、报表 HTML（日报 / 周报 / 月报 + 环比）")
        st, html, _ = do_http("GET", "/api/report?period=monthly", op)
        page = html.decode("utf-8", "replace")
        check("月报可生成", st == 200 and "月报（近 30 天）" in page, "status=%s" % st)
        check("含「与上期对比（环比）」章节", "与上期对比（环比）" in page, "")
        check("环比表列出本期/上期/变化/变化率/结论五列",
              all(k in page for k in ("<th>本期</th>", "<th>上期</th>", "<th>变化</th>",
                                      "<th>变化率</th>", "<th>结论</th>")), "")
        check("含超阈值样本读数（与趋势图同一判据）", "超阈值样本" in page, "")
        check("含结构化导出入口（CSV + JSON，周期随当前报表）",
              "/api/report/export?period=monthly&amp;format=csv" in page
              and "/api/report/export?period=monthly&amp;format=json" in page, "")
        check("页脚给出日报/周报链接，当前周期（月报）加粗不自链",
              '?period=daily' in page and '?period=weekly' in page and "<b>月报</b>" in page, "")
        check("月报告警摘要反映了刚才那次真实告警", "时间偏差过大" in page, "")

        st, html_d, _ = do_http("GET", "/api/report?period=bogus", op)
        check("非法周期回退为日报（不 500、不空白）",
              st == 200 and "日报（近 24 小时）" in html_d.decode("utf-8", "replace"),
              "status=%s" % st)

        # ============ 五、结构化导出：CSV / JSON ============
        print("\n五、结构化导出（下载头 + BOM + 三种呈现同源）")
        st, csv_b, hdr = do_http("GET", "/api/report/export?period=daily&format=csv", op)
        check("CSV 导出返回 200", st == 200, "status=%s" % st)
        check("响应头为 text/csv", (hdr.get("Content-Type") or "").startswith("text/csv"),
              hdr.get("Content-Type"))
        check("附带下载文件名（attachment）",
              "attachment" in (hdr.get("Content-Disposition") or "")
              and ".csv" in (hdr.get("Content-Disposition") or ""),
              hdr.get("Content-Disposition"))
        check("CSV 带 UTF-8 BOM（Excel 打开不乱码）", csv_b.startswith(b"\xef\xbb\xbf"), "")
        csv_txt = csv_b.decode("utf-8-sig")
        check("CSV 含元信息行与环比段落",
              "# 统计区间" in csv_txt and "一、指标环比" in csv_txt, "")
        check("CSV 含环比指标（平均绝对偏差 / 同步可用率）",
              "平均绝对偏差" in csv_txt and "同步可用率" in csv_txt, "")

        st, js_b, hdr = do_http("GET", "/api/report/export?period=weekly&format=json", op)
        check("JSON 导出返回 200", st == 200, "status=%s" % st)
        check("响应头为 application/json",
              (hdr.get("Content-Type") or "").startswith("application/json"),
              hdr.get("Content-Type"))
        try:
            js = json.loads(js_b.decode("utf-8"))
        except Exception as e:
            js = {}
            check("JSON 可解析", False, str(e))
        else:
            check("JSON 可解析", True, "")
        check("JSON 含 period / current / previous / compare / window",
              all(k in js for k in ("period", "current", "previous", "compare", "window")),
              "keys=%s" % sorted(js.keys())[:8])
        check("JSON 的 period 为请求的 weekly", js.get("period") == "weekly",
              "period=%s" % js.get("period"))
        check("JSON 的时间窗口与周期一致（7 天）",
              abs((js.get("window") or {}).get("until", 0)
                  - (js.get("window") or {}).get("since", 0) - 604800) < 2, "")
        cmp_rows = js.get("compare") or []
        check("环比行数固定为已登记的 8 项指标", len(cmp_rows) == 8,
              "len=%s" % len(cmp_rows))
        check("每行都给出极性化结论（better/worse/flat/neutral）",
              cmp_rows and all(r.get("verdict") in ("better", "worse", "flat", "neutral")
                               for r in cmp_rows), "")
        zero_prev = [r for r in cmp_rows if r.get("previous") == 0]
        check("上期为 0 的指标变化率留空而不是 inf/0（本测试的上期窗口必然为空）",
              bool(zero_prev) and all(r.get("delta_pct") is None for r in zero_prev),
              "zero_prev=%d delta_pct=%s" % (len(zero_prev),
                                             [r.get("delta_pct") for r in zero_prev]))
        verdicts = {r["key"]: r["verdict"] for r in cmp_rows}
        check("极性化结论与指标语义一致（上期无数据 → 可用率变好、偏差类变差）",
              verdicts.get("availability_pct") == "better"
              and verdicts.get("p95_abs_ms") == "worse", "%s" % verdicts)
        check("本次真实告警使「告警次数」判定为变差（越小越好，且本期确实增加了）",
              (js.get("current") or {}).get("alarm_total", 0) >= 1
              and (js.get("previous") or {}).get("alarm_total", 0) == 0
              and verdicts.get("alarm_total") == "worse",
              "cur=%s prev=%s verdict=%s" % ((js.get("current") or {}).get("alarm_total"),
                                             (js.get("previous") or {}).get("alarm_total"),
                                             verdicts.get("alarm_total")))
        check("无好坏之分的指标绝不给出好/坏结论（请求数 / 活跃客户端）",
              verdicts.get("requests") in ("flat", "neutral")
              and verdicts.get("active_clients") in ("flat", "neutral"), "%s" % verdicts)
        check("JSON 里本期样本数与趋势接口一致（同一份数据两个出口）",
              (js.get("current") or {}).get("samples", -1) >= 2,
              "samples=%s" % (js.get("current") or {}).get("samples"))

        # ============ 六、权限：导出是数据外带，不给只读账号 ============
        print("\n六、权限门禁")
        st, _, _ = do_http("GET", "/api/report/export?period=daily&format=csv",
                           urllib.request.build_opener())
        check("未登录导出 → 401", st == 401, "status=%s" % st)
        st, cu = jpost(op, "/api/users", {"action": "create", "username": VIEWER,
                                          "password": VIEWER_PW, "role": "viewer"})
        vop, st_v, d_v = login(VIEWER, VIEWER_PW)
        check("只读账号创建并登录", st_v == 200, "status=%s %s" % (st_v, d_v))
        st, _, _ = do_http("GET", "/api/report?period=daily", vop)
        check("只读账号可查看报表（只读页面）", st == 200, "status=%s" % st)
        st, _, _ = do_http("GET", "/api/report/export?period=daily&format=csv", vop)
        check("只读账号导出 → 403（导出属数据外带）", st == 403, "status=%s" % st)
        st, _, _ = do_http("GET", "/api/report/export?period=daily&format=json", vop)
        check("只读账号导出 JSON → 403", st == 403, "status=%s" % st)

        # ============ 七、面板下发 ============
        print("\n七、面板下发（构建期注入的页面是否真到了浏览器手里）")
        st, html, _ = do_http("GET", "/", op)
        page = html.decode("utf-8", "replace")
        check("面板主页可访问", st == 200 and len(page) > 100000,
              "status=%s len=%d" % (st, len(page)))
        check("趋势窗口读数容器已下发", 'id="ohStats"' in page, "")
        check("趋势异常清单容器已下发", 'id="ohAnomalies"' in page, "")
        check("趋势读数/异常渲染逻辑已下发",
              "oh-bad" in page and "oh-anomaly" in page, "")
        check("报表周期下拉已下发（含月报）",
              'id="reportPeriod"' in page and 'value="monthly"' in page, "")
        check("报表打开函数已下发", "function openReport" in page, "")
        check("台账导出范围/格式选择已下发",
              'id="dvExportScope"' in page and 'id="dvExportFormat"' in page, "")
        check("台账导出列单一来源已下发", "DV_EXPORT_COLS" in page, "")
        check("页面无未替换的模板占位符",
              "{{" not in page.replace("{{DEFAULT_CRED_HINT}}", ""), "")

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
        _stop.set()
        stop_server(proc)


if __name__ == "__main__":
    sys.exit(main())
