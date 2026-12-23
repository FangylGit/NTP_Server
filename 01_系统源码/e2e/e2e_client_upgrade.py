# -*- coding: utf-8 -*-
"""客户端远程升级「文件替换 + 回滚」端到端验证（v1.2.12 新增）。

【这个脚本验证什么】
它不模拟、不打桩，直接在 Windows 上**真实执行升级批处理、真实改名替换文件**：

  场景 A（回滚路径）——用两个必定立即退出的真实小程序冒充新旧版本，
      验证"新版本启动即崩"时：旧版本确实被换回来、崩掉的版本被留档为 .failed。
  场景 B（成功路径 · 全保真）——用**交付包里真正的 NTPClient.exe** 当新版本，
      验证：真实 exe 被成功拉起 → 它自己写出健康标记 → 批处理据此判定升级成立、
      **丢弃旧版本备份而不是误回滚**。

【为什么必须做这一步 —— 这是个已经修掉的真缺陷】
最初的批处理只判断"它拉起的那个进程退出了没有"：退出了就回滚。可是它没法区分
"启动即崩"和"正常启动、跑了一阵子后用户在托盘右键退出"。后果是一台**已经升级成功**
的终端会在用户主动退出时被悄悄换回旧版本，而面板上仍显示"升级成功" —— 两边长期不一致
且没有任何告警。修复办法是让新版本启动成功后自己写一个健康标记文件，批处理据此判定。
本脚本场景 B 就是专门锁住这个行为的：先确认健康标记确实由真实 exe 写出，再确认 .old 被清理。

【为什么场景 B 是安全的（不碰生产环境的时钟与计划任务）】
  · 临时目录里放一份 System.ini，把授时服务器指向 192.0.2.1（TEST-NET-1，保留网段、
    不可路由），客户端首次同步必然失败，**绝不会写入本机时钟**；
  · 本机当前不存在 NTPClientAutoStart 计划任务，客户端启动时的"自启动自检"会直接返回、
    不会创建或修改任何计划任务；脚本还会在开始前主动确认这一点，不满足就跳过场景 B；
  · 启动前确认本机没有其它客户端实例在运行（否则会撞上单实例互斥体、拿不到健康标记）；
  · 全程以 `--silent` 启动（不弹窗口），验证完立刻结束它；所有临时文件都在
    build/_e2e_upgrade/ 下，收尾时整体清理。

【解释器】本脚本要 import 客户端源码（其顶层 import tkinter），因此必须用自带 tkinter 的
32 位完整版解释器运行；若用别的解释器启动，脚本会自动用 32 位解释器重新执行自己。
"""
import hashlib
import os
import shutil
import subprocess
import sys
import time

# ---- 解释器自举：客户端源码顶层 import tkinter，缺了就没法验证 ----
try:
    import tkinter  # noqa: F401  仅用于探测可用性
except ImportError:  # 当前解释器没有 tkinter：换 32 位完整版重新执行自己
    PY32 = r"C:\Program Files (x86)\Python314-32\python.exe"
    if os.path.abspath(sys.executable) != os.path.abspath(PY32) and os.path.exists(PY32):
        print(f"[e2e-upg] 当前解释器缺少 tkinter，改用 32 位解释器重新执行：{PY32}", flush=True)
        sys.exit(subprocess.call([PY32, os.path.abspath(__file__)]))
    print("[e2e-upg] 需要自带 tkinter 的完整 32 位 Python（本机为 "
          r"C:\Program Files (x86)\Python314-32）", flush=True)
    sys.exit(2)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLIENT_SRC_DIR = os.path.join(ROOT, "01_系统源码", "客户端")
REAL_CLIENT = os.path.join(ROOT, "02_win系统程序", "客户端", "NTPClient.exe")  # 真实打包产物
E2E_DIR = os.path.join(ROOT, r"build\_e2e_upgrade")
WORK = os.path.join(E2E_DIR, "client")            # 被升级的"程序目录"
LOG = os.path.join(WORK, "logs", "upgrade_console.log")
HEALTH = os.path.join(WORK, ".upgrade_started")   # 健康标记（真实 exe 启动成功后写出）

sys.path.insert(0, CLIENT_SRC_DIR)
sys.dont_write_bytecode = True
import ntp_client as client  # noqa: E402  被测源码（提供批处理生成函数）

HOSTNAME_EXE = r"C:\Windows\System32\hostname.exe"  # 立即退出的真实小程序（冒充"崩掉的新版本"）
WHERE_EXE = r"C:\Windows\System32\where.exe"        # 另一个立即退出的真实小程序（冒充"旧版本"）

fails = []


def check(cond, msg):
    """记录一条断言结果（跑完全部用例再统一汇总）。"""
    if cond:
        print(f"[OK]   {msg}", flush=True)
    else:
        print(f"[FAIL] {msg}", flush=True)
        fails.append(msg)


def sha(path):
    """算文件 SHA256（用来判断某个文件到底是哪一份内容）。"""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def wait_for(pred, timeout, what):
    """轮询等待条件成立；返回是否在超时内成立（用于观察后台批处理的进展）。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.5)
    print(f"[e2e-upg] 等待超时：{what}", flush=True)
    return False


def run_bat(bat_path):
    """按**生产环境相同的分离方式**启动批处理，但不留下常驻 CMD 窗口。

    生产代码用的是 `cmd /c start "" /B <bat>`：批处理必须与调用方分离，否则会随调用方
    退出被连带终止，因此这里的 `start /B` + DETACHED_PROCESS 刻意保持一致。
    额外套一层 `cmd /c` 是测试脚本自己的收敛：Windows 的 `start` 遇到 .bat 时默认用
    `cmd /K` 执行，批处理跑完后 CMD 不退出，会在 `build/_e2e_upgrade/client>` 留下两个
    常驻控制台窗口。它们既消耗桌面资源（系统可能报"内存资源不足，无法处理此命令"），
    又会抢走焦点、让依赖真实弹菜单的其它 E2E（如 e2e_tray_exit）误判失败。
    改成 `cmd /c` 后批处理内容、分离方式都不变，只是执行完自动退出。
    """
    clean_env = {k: v for k, v in os.environ.items()
                 if not k.startswith("_PYI") and not k.startswith("_MEI")}
    return subprocess.Popen(["cmd", "/c", "start", "", "/B", "cmd", "/c", bat_path],
                            env=clean_env,
                            creationflags=getattr(subprocess, "DETACHED_PROCESS", 0x00000008),
                            close_fds=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _run_win(args):
    """执行 Windows 命令行工具并**按 GBK 解码**输出。

    为什么必须显式指定编码：中文 Windows 上 tasklist / taskkill / schtasks 的输出是
    GBK(936)，而 subprocess 默认按 UTF-8 解码 —— 解码异常发生在读取线程里，
    表现为 stdout 变成 None（而不是抛异常中断），于是"进程明明在跑"却被判定成"没在跑"。
    本项目在其它脚本里也踩过同类编码坑，这里统一按 GBK 并允许替换非法字节。
    """
    return subprocess.run(args, capture_output=True, text=True,
                          encoding="gbk", errors="replace")


def client_running():
    """本机是否有 NTPClient.exe 实例在跑。"""
    out = _run_win(["tasklist", "/FI", "IMAGENAME eq NTPClient.exe"]).stdout or ""
    return "NTPClient.exe" in out


def kill_clients():
    """结束本机所有 NTPClient.exe 实例（测试前后收敛环境用）。"""
    _run_win(["taskkill", "/F", "/IM", "NTPClient.exe"])


def prepare_workdir():
    """重建一个干净的被升级"程序目录"。"""
    if os.path.isdir(WORK):
        shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(os.path.join(WORK, "logs"), exist_ok=True)


print("[e2e-upg] 清理历史临时目录", flush=True)
os.makedirs(E2E_DIR, exist_ok=True)
kill_clients()  # 收敛环境
time.sleep(1)

# ==========================================================================
# 场景 A：新版本"启动即崩" → 必须回滚到旧版本
# ==========================================================================
print("\n[e2e-upg] === 场景 A：新版本启动即崩 → 回滚 ===", flush=True)
prepare_workdir()
shutil.copy2(WHERE_EXE, os.path.join(WORK, "NTPClient.exe"))        # 旧版本（当前正在运行的）
shutil.copy2(HOSTNAME_EXE, os.path.join(WORK, "NTPClient.exe.new"))  # 新版本（启动即退出=崩了）
old_sha = sha(os.path.join(WORK, "NTPClient.exe"))
new_sha = sha(os.path.join(WORK, "NTPClient.exe.new"))
check(old_sha != new_sha, "（前置）新旧版本内容可区分，便于判定到底换成了哪一份")

# 用一个不存在于 tasklist 的 PID：跳过"等旧进程退出"的等待，直接进入替换阶段
bat_a = os.path.join(E2E_DIR, "upgrade_a.bat")
with open(bat_a, "w", encoding="gbk", errors="replace") as f:
    f.write(client.build_upgrade_bat(999999, os.path.join(WORK, "NTPClient.exe"),
                                     WORK, LOG, HEALTH))
run_bat(bat_a)

ok = wait_for(lambda: os.path.exists(os.path.join(WORK, "NTPClient.exe.failed")), 40,
              "回滚分支未产生 .failed 文件")
check(ok, "升级批处理已走到回滚分支（生成了 NTPClient.exe.failed 留档）")
time.sleep(2)  # 等它把最后一个 move 做完
cur = os.path.join(WORK, "NTPClient.exe")
check(os.path.exists(cur) and sha(cur) == old_sha,
      "回滚生效：正式名文件已恢复为旧版本内容（终端不会失联）")
check(not os.path.exists(os.path.join(WORK, "NTPClient.exe.old")),
      "回滚后临时备份 .old 已被清理")
failed = os.path.join(WORK, "NTPClient.exe.failed")
check(os.path.exists(failed) and sha(failed) == new_sha,
      "崩掉的新版本被留档为 .failed（便于事后取证）")
check(not os.path.exists(HEALTH), "本次没有健康标记（新版本从未成功启动）")
check(os.path.exists(LOG), "批处理把子进程输出写入了 upgrade_console.log")

# ==========================================================================
# 场景 B：真实交付 exe 成功升级 → 不得误回滚
# ==========================================================================
print("\n[e2e-upg] === 场景 B：真实 exe 成功升级 → 不回滚（全保真） ===", flush=True)

if not os.path.exists(REAL_CLIENT):
    print("[e2e-upg] 未找到打包好的客户端 exe，跳过场景 B（请先运行 "
          "01_系统源码/客户端/build_client.py）", flush=True)
    check(False, "场景 B 未能执行：缺少 客户端工具/NTPClient.exe")
else:
    # 前置条件检查（不满足就跳过，绝不硬来）
    task = _run_win(["schtasks", "/query", "/TN", "NTPClientAutoStart"])
    if task.returncode == 0:
        print("[e2e-upg] 本机已存在 NTPClientAutoStart 计划任务，为避免测试影响它，跳过场景 B",
              flush=True)
        check(True, "场景 B 已按前置条件安全跳过（存在自启动任务）")
    elif client_running():
        print("[e2e-upg] 本机已有客户端实例在运行，跳过场景 B（会撞单实例互斥体）", flush=True)
        check(True, "场景 B 已按前置条件安全跳过（已有实例在运行）")
    else:
        prepare_workdir()
        # 旧版本：先放一份"真实 exe" 之外的占位内容？不行 —— 批处理最终会运行正式名文件，
        # 所以"旧版本"也必须是可执行文件，否则回滚后批处理会去执行一个非 PE 文件。
        # 这里用真实 exe 的**上一版**无从取得，改用另一个立即退出的真实小程序充当旧版本，
        # 它只在"万一发生误回滚"时才会被拉起，正常路径下不会被执行。
        shutil.copy2(WHERE_EXE, os.path.join(WORK, "NTPClient.exe"))         # 旧版本（占位）
        shutil.copy2(REAL_CLIENT, os.path.join(WORK, "NTPClient.exe.new"))   # 新版本：真实交付 exe
        old_sha_b = sha(os.path.join(WORK, "NTPClient.exe"))
        new_sha_b = sha(os.path.join(WORK, "NTPClient.exe.new"))
        check(new_sha_b == sha(REAL_CLIENT), "（前置）新版本内容 = 真实交付的客户端 exe")

        # 关键：临时 System.ini 把授时服务器指向 TEST-NET-1（不可路由网段），
        # 客户端首次同步必然失败 → 绝不会改写本机时钟。同时关掉与中心通信。
        with open(os.path.join(WORK, "System.ini"), "w", encoding="gbk") as f:
            f.write("[Time]\n"
                    ";端到端测试专用：指向保留网段 192.0.2.1（TEST-NET-1），必然同步失败，\n"
                    ";以确保测试过程绝不修改本机系统时钟\n"
                    "ntpserver=192.0.2.1\n"
                    "synctime=3600\n"
                    "timeOffset=0\n"
                    "caption=NTP授时客户端\n"
                    "\n[Center]\n"
                    "address=\n"
                    "key=\n"
                    "enable=0\n")

        bat_b = os.path.join(E2E_DIR, "upgrade_b.bat")
        with open(bat_b, "w", encoding="gbk", errors="replace") as f:
            f.write(client.build_upgrade_bat(999999, os.path.join(WORK, "NTPClient.exe"),
                                             WORK, LOG, HEALTH))
        run_bat(bat_b)

        # 真实 exe 被拉起后会解包（10MB，需数秒）→ 建界面与托盘 → 写健康标记，然后常驻托盘。
        got_health = wait_for(lambda: os.path.exists(HEALTH), 90,
                              "真实 exe 未写出健康标记（它没有真正启动成功）")
        check(got_health, "真实交付 exe 被成功拉起，并自己写出了健康标记 .upgrade_started")
        if got_health:
            with open(HEALTH, "r", encoding="utf-8") as f:
                content = f.read()
            check(client.CLIENT_VERSION in content,
                  f"健康标记记录了正确版本号（{client.CLIENT_VERSION}）：{content.strip()}")
            check(client_running(), "升级后的客户端确实在运行（不是启动后立刻退出）")
            check(sha(os.path.join(WORK, "NTPClient.exe")) == new_sha_b,
                  "此刻正式名文件已是新版本（升级替换已完成）")

            # 模拟"用户主动退出客户端"：这正是旧实现会误回滚的那个时刻
            print("[e2e-upg] 结束客户端进程，观察批处理是否会误回滚…", flush=True)
            kill_clients()
            ok = wait_for(lambda: not os.path.exists(os.path.join(WORK, "NTPClient.exe.old")), 40,
                          "批处理未清理 .old（可能仍卡在等待子进程）")
            time.sleep(2)
            check(ok, "批处理识别出「新版本成功启动过」，已清理旧版本备份 .old")
            check(sha(os.path.join(WORK, "NTPClient.exe")) == new_sha_b,
                  "用户退出客户端后，正式名文件仍是新版本 —— 没有被误回滚（本次修复的核心）")
            check(not os.path.exists(os.path.join(WORK, "NTPClient.exe.failed")),
                  "成功升级路径不产生 .failed 残留")
            check(os.path.exists(os.path.join(WORK, "logs", "client.log")),
                  "新版本自身也写出了运行日志 logs/client.log")

# ==========================================================================
# 收尾：清理临时目录（不留任何残留）
# ==========================================================================
print("\n[e2e-upg] 收尾：结束残留进程并清理临时目录", flush=True)
kill_clients()
time.sleep(1)
shutil.rmtree(E2E_DIR, ignore_errors=True)

print("=" * 62)
if fails:
    print(f"失败 {len(fails)} 项：")
    for m in fails:
        print("  · " + m)
    sys.exit(1)
print("全部通过")
