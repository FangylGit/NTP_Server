# -*- coding: utf-8 -*-
"""NTP 客户端「集中管理 + 安全护栏」单元测试（独立脚本，不依赖 pytest）。

【为什么要有这个文件】
客户端是无人值守的托盘程序，集中管理（心跳 / 配置下发 / 远程升级）与偏差护栏
都属于"出错时现场几乎发现不了、后果却很严重"的逻辑：
  · 护栏失效 → 一次错误的服务器应答就能把终端时钟写到几年之后；
  · 配置下发写坏 System.ini → 现场必须派人去才能恢复；
  · 升级批处理写错 → 替换失败可能留下半个 exe，终端彻底失联。
这些都不能只靠"跑一遍看看"，必须固化成可反复执行的断言。

【如何运行】
    C:\\Program Files (x86)\\Python314-32\\python.exe 客户端工具\\测试\\test_client_center.py
必须用**完整安装的 32 位解释器**：本项目托管解释器未携带 tkinter，
而客户端源码顶部 `import tkinter` 会在加载阶段就失败。

【安全声明】
本脚本只操作系统临时目录下的沙箱文件，绝不触碰真实 System.ini、绝不修改本机时钟、
绝不创建或删除真实的计划任务。
"""
import hashlib  # 造出与假响应一致的 SHA256，用于验证升级包校验分支
import importlib.util  # 按文件路径加载客户端源码（避免与同名模块冲突）
import io  # 构造假的 HTTP 响应体
import os  # 路径与临时目录
import shutil  # 清理沙箱目录
import struct  # 造最小可用的 PE 头
import sys  # 解释器与平台信息
import tempfile  # 生成沙箱目录
import time  # 缓存时效判定

HERE = os.path.dirname(os.path.abspath(__file__))  # 本脚本目录（01_系统源码/客户端测试）
SRC = os.path.join(os.path.dirname(HERE), "客户端")  # 客户端源码目录（01_系统源码/客户端）

PASSED = []  # 通过的用例名
FAILED = []  # 失败的用例（名称, 说明）


def check(name, cond, detail=""):
    """记录一条断言结果（不抛异常，跑完全部用例再统一汇总）。"""
    if cond:
        PASSED.append(name)
        print("  [OK]   %s" % name)
    else:
        FAILED.append((name, detail))
        print("  [FAIL] %s  %s" % (name, detail))


# ---- 沙箱目录：所有文件读写都限制在这里，绝不污染源码目录 ----
SANDBOX = tempfile.mkdtemp(prefix="ntpcli_test_")  # 临时沙箱
SANDBOX_INI = os.path.join(SANDBOX, "System.ini")  # 沙箱内的配置文件路径

# ---- 加载客户端模块 ----
spec = importlib.util.spec_from_file_location("ntp_client_ut", os.path.join(SRC, "ntp_client.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# 把配置路径与程序目录重定向到沙箱：后续 Config.save() 只会写到沙箱里
mod.INI_PATH = SANDBOX_INI
mod.app_dir = lambda: SANDBOX  # 升级标记文件等也会落在沙箱
mod.APP_DIR_FOR_TEST = SANDBOX
# 桩掉两项"会动到真实系统"的外部依赖，避免测试产生任何副作用
mod.is_autostart_enabled = lambda: False  # 心跳里会调它，这里固定返回"未开启自启动"
mod.set_system_time = lambda ts: True  # 即使被调用也不写真实时钟


# ============ 1. 安全护栏 ============
def test_guardrail():
    """偏差护栏：这是安全底线，必须逐条钉死边界。"""
    print("\n[1] 偏差护栏 offset_is_sane()")
    check("上限常量为 24 小时", mod.MAX_ACCEPT_OFFSET == 86400.0,
          "实际 %r" % mod.MAX_ACCEPT_OFFSET)
    check("正常小偏差被接受", mod.offset_is_sane(0.35) is True, "")
    check("刚好等于上限被接受（边界含等号）", mod.offset_is_sane(86400.0) is True, "")
    check("超出上限被拒绝", mod.offset_is_sane(86400.1) is False, "")
    check("负向超出上限同样被拒绝", mod.offset_is_sane(-90000) is False, "")
    check("荒谬的 +6.3 年偏差被拒绝（探针实测用例）", mod.offset_is_sane(200000000.0) is False, "")
    check("非法值(None)按不可信拒绝", mod.offset_is_sane(None) is False, "")
    check("非法值(字符串)按不可信拒绝", mod.offset_is_sane("abc") is False, "")


# ============ 2. 配置读写 ============
def test_config():
    """配置解析与回写：重点验证「未知键不被抹掉」与 [Center] 段映射。"""
    print("\n[2] Config 解析与保存")
    # 造一份"新旧程序共存"的配置文件：含本程序不认识的键、含中文注释、含自定义段
    with open(SANDBOX_INI, "w", encoding="gbk", errors="replace") as f:
        f.write("\r\n".join([
            ";旧程序留下的注释，必须保留",
            "[Time]",
            "ntpserver=192.168.1.10",
            "synctime=60",
            "showad=0",
            "saveSyncLog=1",
            "",
            "[Center]",
            "address=10.0.0.8",
            "port=18080",
            "key=mysecret",
            "",
            "[Vendor]",
            "tel=400-000-0000",
        ]) + "\r\n")

    cfg = mod.Config()
    check("解析 [Time] 段 ntpserver", cfg.get("ntpserver") == "192.168.1.10", cfg.get("ntpserver"))
    check("解析 [Time] 段 synctime", cfg.get("synctime") == "60", cfg.get("synctime"))
    check("解析 [Center] address → center_address",
          cfg.get("center_address") == "10.0.0.8", cfg.get("center_address"))
    check("解析 [Center] key → center_key", cfg.get("center_key") == "mysecret", cfg.get("center_key"))
    check("center_ready()：地址与密钥齐全时为真", cfg.center_ready() is True, "")
    check("get_int 范围夹取", cfg.get_int("synctime", 30, 5, 50) == 50, str(cfg.get_int("synctime", 30, 5, 50)))

    cfg.data["ntpserver"] = "172.16.0.9"  # 改一项，验证是否落盘
    check("保存成功", cfg.save() is True, "")

    with open(SANDBOX_INI, "r", encoding="gbk", errors="replace") as f:
        text = f.read()
    check("新值已写入", "ntpserver=172.16.0.9" in text, "")
    check("未知键 showad 未被抹掉（历史缺陷回归）", "showad=0" in text, "")
    check("未知键 saveSyncLog 未被抹掉", "saveSyncLog=1" in text, "")
    check("自定义段 [Vendor] 未被抹掉", "[Vendor]" in text and "tel=400-000-0000" in text, "")
    check("中文注释被保留", ";旧程序留下的注释，必须保留" in text, "")
    check("[Center] 段的键以短名写回（address= 而非 center_address=）",
          "address=10.0.0.8" in text, "")

    # 重复保存不得让文件膨胀（自己生成的注释必须被识别出来、不重复追加）
    n1 = len(text)
    cfg.save()
    with open(SANDBOX_INI, "r", encoding="gbk", errors="replace") as f:
        text2 = f.read()
    check("重复保存内容不膨胀（自家注释不会被重复追加）", len(text2) == n1,
          "%d → %d" % (n1, len(text2)))
    check("运维自己写的注释在多次保存后仍在", ";旧程序留下的注释，必须保留" in text2, "")

    # 密钥缺失时必须判定为"不可用"，防止漏配变成裸奔
    cfg2 = mod.Config()
    cfg2.data["center_key"] = ""
    check("center_ready()：缺密钥时为假", cfg2.center_ready() is False, "")
    cfg2.data["center_key"] = "k"
    cfg2.data["center_address"] = ""
    check("center_ready()：缺地址时为假", cfg2.center_ready() is False, "")
    cfg2.data["center_address"] = "a"
    cfg2.data["center_enable"] = "0"
    check("center_ready()：显式关闭时为假", cfg2.center_ready() is False, "")


# ============ 3. 升级批处理生成 ============
def test_upgrade_bat():
    """升级批处理是"程序替换自身"的全部实现，逐条校验其关键行。"""
    print("\n[3] 升级辅助批处理 build_upgrade_bat()")
    bat = mod.build_upgrade_bat(4321, r"C:\app\NTPClient.exe", r"C:\app", r"C:\app\logs\up.log")
    check("等待旧进程退出：按 PID 轮询", "tasklist /FI \"PID eq 4321\"" in bat, "")
    check("等待有次数上限（最多 60 次，防死等）", "if %n% GEQ 60 goto ready" in bat, "")
    check("百分号转义正确（%n% 而非 %%n%%）", "%%n%%" not in bat, "")
    check("先改名旧 exe 为 .old（Windows 不允许覆盖运行中的 exe）",
          'move /y "NTPClient.exe" "NTPClient.exe.old"' in bat, "")
    check("再把 .new 改名为正式名",
          'move /y "NTPClient.exe.new" "NTPClient.exe"' in bat, "")
    check("新版本以 --silent 拉起（升级后静默驻留托盘）",
          '"C:\\app\\NTPClient.exe" --silent' in bat, "")
    check("含回滚分支", ":rollback" in bat, "")
    check("新版本启动即退出时自动换回旧版本",
          'move /y "NTPClient.exe.old" "NTPClient.exe"' in bat and ".failed" in bat, "")
    check("清空 PyInstaller 父子进程环境变量（否则新实例拒绝启动）",
          "set _PYI_PARENT_PROCESS_LEVEL=" in bat and "set _MEIPASS2=" in bat, "")
    check("先切到程序目录再操作（避免相对路径找不到文件）", 'cd /d "C:\\app"' in bat, "")

    # ---- 健康标记判定（v1.2.12 修复：区分"启动即崩"与"正常启动后退出"）----
    # 背景：旧实现只看"批处理拉起的进程退出了没"，于是已升级成功的终端会在用户主动退出时
    # 被悄悄换回旧版本，而面板仍显示"升级成功"。现在改为看新版本有没有写出健康标记。
    health = r"C:\app\.upgrade_started"
    bat_h = mod.build_upgrade_bat(4321, r"C:\app\NTPClient.exe", r"C:\app",
                                  r"C:\app\logs\up.log", health)  # 带显式健康标记路径
    pos_del = bat_h.find('del /q "%s"' % health)          # 标记清空（必须在拉起新版本之前）
    pos_launch = bat_h.find('"C:\\app\\NTPClient.exe" --silent')
    pos_check = bat_h.find('if exist "%s" goto upgraded' % health)
    pos_rollback = bat_h.find(":rollback")
    check("使用传入的健康标记路径（而非写死文件名）", health in bat_h, "")
    check("拉起新版本前先清空上次的健康标记（否则旧标记会让崩溃版本被误判为成功）",
          0 < pos_del < pos_launch, f"del@{pos_del} launch@{pos_launch}")
    check("拉起新版本后先判定健康标记，再考虑回滚",
          0 < pos_launch < pos_check < pos_rollback, f"launch@{pos_launch} check@{pos_check}")
    check("健康标记存在 → 走 :upgraded 分支（丢弃旧版本备份，绝不回滚）",
          ":upgraded" in bat_h and 'del /q "NTPClient.exe.old"' in bat_h, "")
    check("未传健康标记路径时使用默认文件名（保证调用方漏传也不会退化成「总是回滚」）",
          mod.UPGRADE_HEALTH in bat, "")


# ============ 4. 升级包下载与校验 ============
def _fake_pe(machine=0x14C):
    """造一个最小可解析的 PE 镜像：仅满足"读 PE 头取架构字段"的需要。"""
    buf = bytearray(0x400)
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)  # e_lfanew
    buf[pe_off:pe_off + 4] = b"PE\x00\x00"  # PE 签名
    struct.pack_into("<H", buf, pe_off + 4, machine)  # Machine 字段
    return bytes(buf)


class _FakeResp:
    """最小可用的 urlopen 返回值替身（支持 with 语句与流式 read）。"""

    def __init__(self, body, headers):
        self._f = io.BytesIO(body)
        self.headers = headers

    def read(self, n=-1):
        return self._f.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_real_urlopen = mod.urllib.request.urlopen  # 保存真实实现，测试结束必须还原


def test_download():
    """升级包下载：SHA256 不符与架构不符都必须被拒绝，且半截文件要清掉。"""
    print("\n[4] 升级包下载与校验 download_upgrade()")
    body = _fake_pe(0x14C)  # 合法 32 位包
    sha = hashlib.sha256(body).hexdigest().upper()
    dest = os.path.join(SANDBOX, "NTPClient.exe.new")

    # 4.1 正常：校验通过
    mod.urllib.request.urlopen = lambda req, timeout=None: _FakeResp(
        body, {"X-Pkg-Sha256": sha, "X-Pkg-Version": "1.2.12"})
    if os.path.isfile(dest):
        os.remove(dest)
    ok, msg = mod.download_upgrade("http://x/api/client/pkg", "k", dest)
    check("SHA256 与架构均正确 → 下载成功", ok is True, msg)
    check("文件已落盘", os.path.isfile(dest), "")

    # 4.2 SHA256 不符：必须拒绝且删除文件
    mod.urllib.request.urlopen = lambda req, timeout=None: _FakeResp(
        body, {"X-Pkg-Sha256": "0" * 64, "X-Pkg-Version": "1.2.12"})
    ok, msg = mod.download_upgrade("http://x/api/client/pkg", "k", dest)
    check("SHA256 不符 → 下载失败", ok is False, msg)
    check("校验失败后已清理半截文件", not os.path.isfile(dest), "")

    # 4.3 架构不符（64 位包推给 32 位终端）：必须拒绝
    body64 = _fake_pe(0x8664)  # x64
    sha64 = hashlib.sha256(body64).hexdigest().upper()
    mod.urllib.request.urlopen = lambda req, timeout=None: _FakeResp(
        body64, {"X-Pkg-Sha256": sha64, "X-Pkg-Version": "1.2.12"})
    ok, msg = mod.download_upgrade("http://x/api/client/pkg", "k", dest)
    check("非 32 位架构 → 下载失败", ok is False, msg)
    check("架构不符后已清理文件", not os.path.isfile(dest), "")

    # 4.4 网络异常：也不能留残留文件
    def _boom(req, timeout=None):
        raise mod.urllib.error.URLError("connection refused")

    mod.urllib.request.urlopen = _boom
    ok, msg = mod.download_upgrade("http://x/api/client/pkg", "k", dest)
    check("网络不可达 → 下载失败", ok is False, msg)
    check("网络失败后已清理文件", not os.path.isfile(dest), "")

    mod.urllib.request.urlopen = _real_urlopen  # 还原，避免影响其它用例


# ============ 5. 升级结果标记 ============
def test_upgrade_mark():
    """升级结果标记：决定中心看到的是"升级成功"还是"已回滚"。"""
    print("\n[5] 升级结果标记 check_pending_upgrade()")
    path = mod.upgrade_mark_path()
    check("标记路径落在程序目录下", path.startswith(SANDBOX), path)

    check("无标记时返回 None", mod.check_pending_upgrade() is None, "")

    # 5.1 标记版本与当前版本一致 → 判定升级成功
    with open(path, "w", encoding="utf-8") as f:
        f.write('{"target_version": "%s", "from_version": "1.2.11"}' % mod.CLIENT_VERSION)
    r = mod.check_pending_upgrade()
    check("版本一致 → ok=True", bool(r and r.get("ok")), repr(r))
    check("读取后标记文件即被删除（保证只上报一次）", not os.path.isfile(path), "")

    # 5.2 标记版本与实际版本不符 → 判定失败（典型情形：批处理已回滚）
    with open(path, "w", encoding="utf-8") as f:
        f.write('{"target_version": "9.9.9"}')
    r = mod.check_pending_upgrade()
    check("版本不符 → ok=False（识别出已回滚）", bool(r and r.get("ok") is False), repr(r))

    # 5.3 标记文件损坏 → 不能抛异常，按失败处理
    with open(path, "w", encoding="utf-8") as f:
        f.write("{不是合法 JSON")
    r = mod.check_pending_upgrade()
    check("损坏的标记不抛异常", isinstance(r, dict), repr(r))

    # 5.4 健康标记 mark_upgrade_healthy()：这条链路决定批处理会不会误回滚
    hp = mod.upgrade_health_path()
    check("健康标记路径落在程序目录下", hp.startswith(SANDBOX), hp)
    if os.path.exists(hp):
        os.remove(hp)
    mod.mark_upgrade_healthy()
    check("mark_upgrade_healthy() 能写出健康标记文件", os.path.isfile(hp), hp)
    if os.path.isfile(hp):
        with open(hp, "r", encoding="utf-8") as f:
            data = f.read()
        check("健康标记内含当前版本号（批处理只判存在性，人排查时靠版本号）",
              mod.CLIENT_VERSION in data, data)
        check("健康标记是合法 JSON（现场可直接用记事本看懂）",
              isinstance(__import__("json").loads(data), dict), data)
        # 与"升级结果标记"是两个文件，不能互相顶掉
        check("健康标记与升级结果标记是两个独立文件",
              os.path.abspath(hp) != os.path.abspath(mod.upgrade_mark_path()), hp)
        # 重复写出必须覆盖成功（否则旧标记会一路留着，掩盖真实启动情况）
        mod.mark_upgrade_healthy()
        check("重复调用不报错且覆盖成功（可安全地在每次启动时调用）", os.path.isfile(hp), hp)
        os.remove(hp)


# ============ 6. 机器码与自启动指向校验 ============
def test_machine_code_and_autostart():
    """机器码稳定性 / 自启动任务指向判定。"""
    print("\n[6] 机器码与自启动指向校验")
    mc = mod.machine_code()
    check("机器码格式为 XXXX-XXXX-XXXX-XXXX",
          len(mc) == 19 and mc.count("-") == 3 and all(c in "0123456789ABCDEF-" for c in mc), mc)
    check("同一台机器两次计算一致（保证中心能认出同一终端）", mod.machine_code() == mc, "")

    real_exe = sys.executable
    script = os.path.abspath(sys.argv[0])
    frozen = getattr(sys, "frozen", False)
    if frozen:  # 打包态：任务里只需要 exe 路径
        good = '"%s" --silent' % real_exe
        stale = '"C:\\Other\\NTPClient.exe" --silent'
    else:  # 源码态：必须是"解释器 + 本脚本"，只有解释器说明任务指向了另一个副本
        good = '"%s" "%s" --silent' % (real_exe, script)
        stale = '"%s" "C:\\old\\ntp_client.py" --silent' % real_exe
    check("任务指向当前程序 → 判定为「自己的」", mod._autostart_points_here(good) is True, good)
    check("源码态：脚本路径已过期 → 判定为不是自己",
          mod._autostart_points_here(stale) is False, stale)
    check("任务指向别的程序 → 判定为不是自己",
          mod._autostart_points_here('"C:\\Other\\NTPClient.exe" --silent') is False, "")
    check("空字符串 → 判定为不是自己",
          mod._autostart_points_here("") is False, "")
    check("正反斜杠差异不应误判",
          mod._autostart_points_here(good.replace("\\", "/")) is True, "")


# ============ 7. 配置下发（心跳指令执行） ============
def test_apply_config():
    """中心下发配置：应合并写入 System.ini、递增记录版本号、并回调通知界面。"""
    print("\n[7] 中心配置下发 apply_config()")
    with open(SANDBOX_INI, "w", encoding="gbk", errors="replace") as f:
        f.write("[Time]\r\nntpserver=1.1.1.1\r\nsynctime=30\r\ntimeOffset=0\r\n"
                "showad=0\r\n[Center]\r\naddress=10.0.0.8\r\nkey=k\r\n")

    cfg = mod.Config()
    called = []
    link = mod.CenterLink(cfg, on_config_applied=lambda: called.append(1))
    link.apply_config({"ntpserver": "10.0.0.5", "synctime": "15",
                       "timeOffset": "-2", "heartbeat_interval": "45"}, 7)

    check("服务器地址已应用", cfg.get("ntpserver") == "10.0.0.5", cfg.get("ntpserver"))
    check("同步间隔已应用", cfg.get("synctime") == "15", cfg.get("synctime"))
    check("时间偏移已应用", cfg.get("timeOffset") == "-2", cfg.get("timeOffset"))
    check("心跳间隔已应用", cfg.get("center_heartbeat") == "45", cfg.get("center_heartbeat"))
    check("已记录配置版本号 rev=7", link.applied_rev == 7, str(link.applied_rev))
    check("已回调通知界面刷新", len(called) == 1, str(called))

    with open(SANDBOX_INI, "r", encoding="gbk", errors="replace") as f:
        text = f.read()
    check("新配置已落盘", "ntpserver=10.0.0.5" in text, "")
    check("未知键 showad 依然被保留", "showad=0" in text, "")

    # 空值表示"该项不下发"，不得把已有配置清空
    link.apply_config({"ntpserver": ""}, 8)
    check("空值不下发（不清空已有配置）", cfg.get("ntpserver") == "10.0.0.5", cfg.get("ntpserver"))


# ============ 8. 心跳与一次性结果上报 ============
def test_heartbeat():
    """心跳：领取指令；升级结果在发送失败时必须保留待下次补报。"""
    print("\n[8] 心跳与结果上报 _once()")
    with open(SANDBOX_INI, "w", encoding="gbk", errors="replace") as f:
        f.write("[Time]\r\nntpserver=1.1.1.1\r\n[Center]\r\naddress=10.0.0.8\r\nkey=k\r\n")
    cfg = mod.Config()
    link = mod.CenterLink(cfg)

    seen = {}  # 记录最后一次上报的报文与返回的指令

    def fake_post(path, payload):
        seen["path"], seen["payload"] = path, payload
        return seen.get("resp")

    link._post = fake_post  # 桩掉网络

    # 8.1 网络失败：不能抛异常
    seen["resp"] = None
    link._once()
    check("心跳失败不抛异常", True, "")
    check("心跳打到正确的接口", seen["path"] == "/api/client/heartbeat", seen.get("path"))
    check("上报含机器码", bool(seen["payload"].get("machine_code")), "")
    check("上报含客户端版本", seen["payload"].get("client_version") == mod.CLIENT_VERSION, "")
    check("上报含鉴权密钥", seen["payload"].get("key") == "k", "")
    check("未连上中心时不标记在线", link.last_ok_at is None, "")

    # 8.2 有"待上报的升级结果"时：发送失败必须保留，绝不能丢
    mark = mod.upgrade_mark_path()
    with open(mark, "w", encoding="utf-8") as f:
        f.write('{"target_version": "%s"}' % mod.CLIENT_VERSION)
    link._pending = None
    link._once()  # 从标记文件读入内存，但发送失败
    check("发送失败后升级结果仍留在内存待补报", link._pending is not None, repr(link._pending))

    # 8.3 发送成功：结果上报给中心，并从内存清掉
    seen["resp"] = {"ok": True}
    link._once()
    check("升级结果随心跳上报给中心", "upgrade_result" in seen["payload"], "")
    check("中心确认后清空待上报结果", link._pending is None, repr(link._pending))
    check("成功心跳后标记为中心在线", link.last_ok_at is not None, "")

    # 8.4 心跳必须带本机 MAC（中心侧 ARP 邻居表只覆盖同网段，跨路由查不到，
    #     只能由客户端自报）。取不到时也要带这个键（值为空串），中心据此显示「—」。
    check("上报含 mac 字段", "mac" in seen["payload"], repr(sorted(seen["payload"].keys())))
    mac = seen["payload"].get("mac")
    check("mac 为空串或合法 MAC 格式",
          mac == "" or (len(mac.split(":")) == 6 and all(len(x) == 2 for x in mac.split(":"))),
          repr(mac))

    # 8.4 领取配置与升级指令
    got = {}
    link.do_upgrade = lambda info: got.update({"upgrade": info})
    seen["resp"] = {"ok": True, "config": {"ntpserver": "10.1.1.1"}, "config_rev": 2,
                    "upgrade": {"version": "1.2.13", "url": "/api/client/pkg"}}
    link._once()
    check("配置指令已被执行", cfg.get("ntpserver") == "10.1.1.1", cfg.get("ntpserver"))
    check("升级指令已转交 do_upgrade", got.get("upgrade", {}).get("version") == "1.2.13", repr(got))

    # 8.5 已经是目标版本：真实实现必须直接短路（不发包、不写标记、不退出进程）
    link2 = mod.CenterLink(cfg)
    mod.CenterLink.do_upgrade(link2, {"version": mod.CLIENT_VERSION})  # 调用未被替换的真实实现
    check("目标版本与当前一致 → 直接短路，不产生任何待上报结果",
          link2._pending is None, repr(link2._pending))

    # 8.6 源码运行态收到升级指令：必须拒绝，绝不能真去替换文件（测试进程就是源码态）
    mod.CenterLink.do_upgrade(link2, {"version": "9.9.9"})
    check("源码运行态拒绝自升级并生成失败上报",
          bool(link2._pending and link2._pending.get("ok") is False), repr(link2._pending))


# ============ 9. 托盘右键菜单（退出入口） ============
# 为什么单独为一颗菜单项写用例：本客户端的"窗口关闭按钮"是**最小化到托盘**，
# 也就是说托盘右键菜单里的"退出"是**唯一**能正常结束进程的入口。它一旦不工作，
# 现场就只能用任务管理器杀进程（2026-09-17 现场反馈「NtpClient 退出功能无效」）。
try:
    import win32con as _wc  # 真实常量（客户端测试按项目约定用 32 位解释器，已装 pywin32）
except Exception:  # 兜底：拿不到 pywin32 时用等值常量，用例仍可运行
    class _WC(object):
        TPM_LEFTALIGN = 0x0000
        TPM_RETURNCMD = 0x0100
        TPM_NONOTIFY = 0x0080
        MF_STRING = 0x0000
        MF_SEPARATOR = 0x0800
        WM_LBUTTONUP = 0x0202
        WM_LBUTTONDBLCLK = 0x0203
        WM_RBUTTONUP = 0x0205
        WM_NULL = 0x0000
    _wc = _WC()


class _FakeWinGui(object):
    """只实现 Tray._wnd_proc 用到的 win32gui 接口，并把 TrackPopupMenu 的
    **返回值语义忠实复刻成 Win32 的真实行为**：

      · 带 TPM_RETURNCMD  → 返回用户选中的菜单项 ID（这里用 picked 模拟）
      · 不带 TPM_RETURNCMD → 返回 BOOL（成功即 1），而不是菜单项 ID

    这条差异正是缺陷根源，所以桩必须照样实现 —— 否则用例无法复现旧行为，
    也就失去守门意义（旧代码跑本用例必须失败）。
    """

    def __init__(self, picked):
        self.picked = picked   # 模拟"用户点了哪一项"（1=显示主界面，2=退出）
        self.flags = None      # 记录实际传入的 flags，供断言

    def CreatePopupMenu(self):
        return object()

    def AppendMenu(self, *a):
        pass

    def GetCursorPos(self):
        return (0, 0)

    def SetForegroundWindow(self, hwnd):
        pass

    def PostMessage(self, *a):
        pass

    def DefWindowProc(self, *a):
        return 0

    def TrackPopupMenu(self, menu, flags, x, y, reserved, hwnd, rect):
        self.flags = flags
        return self.picked if (flags & _wc.TPM_RETURNCMD) else 1   # ← 复刻真实语义


class _FakeWinApi(object):
    """_wnd_proc 里只用到 GetModuleHandle（本用例其实不走这条路），补个空实现。"""

    def GetModuleHandle(self, *a):
        return 1


def _drive_tray_menu(picked):
    """构造一个不启动线程/不建真窗口的 Tray，喂一次"右键菜单选中某项"，返回被调用的回调名列表。"""
    tray = mod.Tray.__new__(mod.Tray)   # 不走 __init__：它会起线程建真实托盘图标
    tray.hwnd = 1
    tray.title = "单测"
    calls = []
    tray.on_show = lambda: calls.append("show")
    tray.on_exit = lambda: calls.append("exit")
    gui = _FakeWinGui(picked)
    tray._mods = (_FakeWinApi(), _wc, gui)   # 注入桩，替换掉真实 win32 模块
    tray._wnd_proc(1, mod.Tray.WM_TRAY, 0, _wc.WM_RBUTTONUP)   # 模拟托盘右键抬起
    return calls, gui


def test_tray_menu():
    """托盘右键菜单：选『退出』必须走退出，选『显示主界面』必须走显示。"""
    print("\n[9] 托盘右键菜单（退出入口）")

    calls, gui = _drive_tray_menu(picked=2)   # 用户点了"退出"
    check("选中『退出』触发退出回调（不是显示窗口）", calls == ["exit"], "实际 %r" % (calls,))
    check("调用 TrackPopupMenu 时带 TPM_RETURNCMD（否则返回值是 BOOL 而非菜单项 ID）",
          bool((gui.flags or 0) & _wc.TPM_RETURNCMD),
          "实际 flags=0x%X" % (gui.flags or 0,))
    check("同时带 TPM_NONOTIFY（不再依赖系统补发 WM_COMMAND）",
          bool((gui.flags or 0) & _wc.TPM_NONOTIFY), "实际 flags=0x%X" % (gui.flags or 0,))

    calls2, _ = _drive_tray_menu(picked=1)    # 用户点了"显示主界面"
    check("选中『显示主界面』仍触发显示回调（本次修复没有把它改坏）",
          calls2 == ["show"], "实际 %r" % (calls2,))


def test_multi_server():
    """多中心服务器（双机冗余）：地址解析 + 按延迟选优 + 全部失败抛异常。"""
    print("\n[10] 多中心服务器（双机冗余）")
    check("逗号分隔解析为两台",
          mod.parse_ntp_servers("192.168.1.10,192.168.1.11") == ["192.168.1.10", "192.168.1.11"], "")
    check("空格分隔也能解析",
          mod.parse_ntp_servers("192.168.1.10 192.168.1.11") == ["192.168.1.10", "192.168.1.11"], "")
    check("混用逗号+空格去重",
          mod.parse_ntp_servers("192.168.1.10, 192.168.1.11") == ["192.168.1.10", "192.168.1.11"], "")
    check("单台服务器",
          mod.parse_ntp_servers("192.168.1.10") == ["192.168.1.10"], "")
    check("空串/空白返回空列表",
          mod.parse_ntp_servers("  ") == [], "")

    _orig_query = mod.query_ntp  # 备份真实查询函数，测完恢复

    def _fake_query(host, timeout=3.0):
        if host == "bad":
            raise RuntimeError("unreachable")
        if host == "slow":
            return (0.01, 0.5, 1234567890.0)  # 延迟 0.5s
        return (0.02, 0.05, 1234567890.0)      # fast：延迟 0.05s

    mod.query_ntp = _fake_query
    try:
        host, off, delay, _ts = mod.query_ntp_best(["bad", "slow", "fast"])
        check("坏服务器被跳过、按延迟最小选优", host == "fast" and abs(delay - 0.05) < 1e-9,
              "实际 host=%s delay=%r" % (host, delay))
    finally:
        mod.query_ntp = _orig_query

    def _all_down(host, timeout=3.0):
        raise RuntimeError("down")

    mod.query_ntp = _all_down
    try:
        try:
            mod.query_ntp_best(["a", "b"])
            check("全部失败抛异常", False, "未抛异常")
        except RuntimeError as e:
            check("全部失败抛异常并带原因", "所有服务器均不可达" in str(e), str(e))
    finally:
        mod.query_ntp = _orig_query


def test_local_mac():
    """本机 MAC 采集：必须取到**实际通信那块网卡**的 MAC，且格式合法。

    【为什么这条重要】
    现场机器常同时装有 VMware / Hyper-V / 蓝牙 / VPN 等虚拟网卡。
    uuid.getnode() 返回的是**任意一块**网卡的 MAC（按注册顺序），实测在同时装有
    VMware 与蓝牙网卡的机器上给出的是蓝牙虚拟网卡的地址 —— 与设备实际身份对不上，
    中心侧显示的 MAC 会是错的。WMI 主方案按"实际通信 IP"匹配，可避开这个问题。

    这里断言的是**契约**（格式合法、非随机值、缓存生效、失败降级为空串），
    而不是某个具体 MAC —— 具体值随机器而异。
    """
    print("\n[11] 本机 MAC 采集 local_mac()")
    mac = mod.local_mac()
    check("local_mac 返回字符串", isinstance(mac, str), repr(mac))
    if mac:
        parts = mac.split(":")
        check("MAC 为 6 段冒号分隔", len(parts) == 6, repr(mac))
        check("MAC 每段为两位十六进制",
              all(len(p) == 2 and all(ch in "0123456789ABCDEF" for ch in p) for p in parts),
              repr(mac))
        check("MAC 不是全 0 / 全 F（那不是真实单播地址）",
              len(set(parts)) > 1, repr(mac))
    else:
        check("取不到时返回空串（中心显示「—」，不编造）", mac == "", repr(mac))

    # 缓存：第二次调用不应再查一次系统（WMI 查询约 100ms，心跳每 60 秒一次）
    mod._MAC_CACHE["value"] = "AA:BB:CC:DD:EE:FF"
    mod._MAC_CACHE["at"] = time.time()
    check("命中缓存直接返回", mod.local_mac() == "AA:BB:CC:DD:EE:FF", mod.local_mac())

    # 兜底路径：uuid.getnode() 的结果必须是规范化的 6 段，且不接受随机值
    fallback = mod._mac_via_uuid()
    if fallback:
        check("兜底 MAC 格式合法", len(fallback.split(":")) == 6, repr(fallback))
    else:
        check("兜底取不到时返回空串", fallback == "", repr(fallback))


def run():
    """执行全部用例并汇总。"""
    print("=" * 68)
    print("NTP 客户端集中管理单元测试  沙箱：%s" % SANDBOX)
    print("=" * 68)
    for fn in (test_guardrail, test_config, test_upgrade_bat, test_download,
               test_upgrade_mark, test_machine_code_and_autostart,
               test_apply_config, test_heartbeat, test_tray_menu, test_multi_server,
               test_local_mac):
        try:
            fn()
        except Exception as e:  # 单个用例抛异常也继续跑完，便于一次性看到全部问题
            check("%s 执行异常" % fn.__name__, False, repr(e))
    print("\n" + "=" * 68)
    print("通过 %d 项，失败 %d 项" % (len(PASSED), len(FAILED)))
    for name, detail in FAILED:
        print("  · 失败：%s %s" % (name, detail))
    print("=" * 68)
    return 1 if FAILED else 0


if __name__ == "__main__":
    code = 1
    try:
        code = run()
    finally:
        shutil.rmtree(SANDBOX, ignore_errors=True)  # 无条件清理沙箱
    sys.exit(code)
