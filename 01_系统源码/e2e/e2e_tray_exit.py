# -*- coding: utf-8 -*-
"""E2E：真实托盘菜单「退出」必须真的结束客户端进程。

【为什么非要在真 GUI 上跑一遍】
本缺陷的根因是 **Win32 API 的返回值语义**：TrackPopupMenu 不带 TPM_RETURNCMD 时返回的是
BOOL（成功即 1），而不是被选中的菜单项 ID。单测里用的是模拟桩，只能证明"我们按预期传了
参数"，**不能证明真实的 Win32 在带该 flag 时确实返回菜单项 ID**。所以这里起真实客户端，
向真实的托盘隐藏窗口投递"右键抬起"，再用键盘在真实弹菜单里选中第 2 项（退出），
看进程到底有没有结束。

【三种模式】
    python 01_系统源码/e2e/e2e_tray_exit.py          # 验证已修复的源码            → 期望进程退出
    python 01_系统源码/e2e/e2e_tray_exit.py --old    # 反向验证：还原旧写法        → 期望退不掉
    python 01_系统源码/e2e/e2e_tray_exit.py --live   # 直接对**已在运行**的
                                              # NTPClient.exe 复现现场缺陷  → 期望退不掉
                                              # 且主窗口被弹出（缺陷特征）

必须用带 tkinter 的 32 位解释器运行：
    "C:\\Program Files (x86)\\Python314-32\\python.exe" 01_系统源码/e2e/e2e_tray_exit.py
临时目录落在 build/_e2e_tray/（属临时产物，随 build/ 一起清）。

安全约束：
· 临时 System.ini 把授时服务器指向 192.0.2.1（TEST-NET-1 保留网段），同步必然失败，
  **绝不改写本机时钟**；[Center] 关闭，不与中心通信。
· 自建实例以 --silent 启动（只驻留托盘）；程序目录隔离到临时目录，
  不会在 `01_系统源码/客户端/` 留下 System.ini 或 logs。
· 自建实例会把单实例互斥体名改成 E2E 专用名，避免与现场正在运行的客户端互相挡。
  （互斥体是 `Global\\NTPClientSingleInstance`，机器级生效，不改名就一定起不来。）
· --live 模式只"看"和"发消息"，**不结束、不修改**现场那个实例。
"""
import os
import shutil
import subprocess
import sys
import threading
import time

import win32con
import win32gui

HERE = os.path.dirname(os.path.abspath(__file__))              # 01_系统源码/e2e
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))         # 仓库根
SRC = os.path.join(ROOT, "01_系统源码", "客户端", "ntp_client.py")
# 隔离工作目录放在 build/ 下：build/ 是可随时清空的临时目录，测试残留不会污染源码树
WORK = os.path.join(ROOT, "build", "_e2e_tray")
PY32 = r"C:\Program Files (x86)\Python314-32\python.exe"       # 必须带 tkinter 的 32 位解释器

LIVE = "--live" in sys.argv            # 模式三：针对正在运行的现场实例
OLD_MODE = "--old" in sys.argv         # 模式二：反向验证（还原旧写法）
EXPECT_EXIT = not LIVE and not OLD_MODE

MAIN_TITLE_LIVE = "NTP授时客户端"       # 现场实例的窗口标题（取自其 System.ini caption）
MAIN_TITLE_TEST = "NTP授时客户端E2E"    # 自建实例用独立标题，避免 FindWindow 认错窗口

PASSED, FAILED = [], []


def check(name, cond, detail=""):
    if cond:
        PASSED.append(name)
        print("  [OK]   %s" % name, flush=True)
    else:
        FAILED.append((name, detail))
        print("  [FAIL] %s  %s" % (name, detail), flush=True)


def wait_for(pred, timeout, desc):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if pred():
                return True
        except Exception:
            pass
        time.sleep(0.2)
    print("[e2e] 超时未满足：%s（等待 %.0f 秒）" % (desc, timeout), flush=True)
    return False


def _run_win(args):
    """调用 Windows 命令并按 GBK 解码。

    中文 Windows 上 tasklist/schtasks 输出是 GBK；默认 UTF-8 解码会在读取线程抛异常，
    结果是 stdout 变成 None —— 表现为"命令跑了却拿不到输出"，极易误判成"没在运行"。
    """
    return subprocess.run(args, capture_output=True, encoding="gbk", errors="replace", timeout=30)


def client_pids():
    """取当前在跑的 NTPClient.exe 进程号列表。"""
    out = _run_win(["tasklist", "/FI", "IMAGENAME eq NTPClient.exe", "/FO", "CSV", "/NH"]).stdout or ""
    pids = []
    for line in out.splitlines():
        parts = [p.strip().strip('"') for p in line.split(",")]
        if len(parts) > 1 and parts[0].lower() == "ntpclient.exe" and parts[1].isdigit():
            pids.append(int(parts[1]))
    return pids


def find_tray_window():
    """客户端的托盘隐藏窗口：类名 NtpClientTrayWnd，标题 tray。"""
    return win32gui.FindWindow("NtpClientTrayWnd", "tray")


def press_second_item():
    """等弹菜单出现后，用键盘把第 2 项（退出）选中并回车。"""
    menu = None
    for _ in range(80):
        menu = win32gui.FindWindow("#32768", None)      # 系统弹菜单的窗口类名
        if menu:
            break
        time.sleep(0.1)
    if not menu:
        print("[e2e] 未找到弹菜单窗口（菜单没有弹出来）", flush=True)
        return
    for _ in range(2):                                   # 下移两次 → 高亮第 2 项（退出）
        win32gui.PostMessage(menu, win32con.WM_KEYDOWN, win32con.VK_DOWN, 0)
        time.sleep(0.25)
    win32gui.PostMessage(menu, win32con.WM_KEYDOWN, win32con.VK_RETURN, 0)


def prepare():
    """准备隔离工作目录：源码副本（改互斥体名）+ 指向不可路由网段的 System.ini。"""
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, exist_ok=True)
    dst = os.path.join(WORK, "ntp_client.py")
    shutil.copy2(SRC, dst)

    import io
    text = io.open(dst, encoding="utf-8").read()

    # 互斥体改名：否则会与现场正在运行的客户端撞车（Global\ 前缀机器级生效），
    # 本实例会直接判定"已有实例"然后立刻退出，测试永远拿不到托盘窗口。
    mt = '"Global\\\\NTPClientSingleInstance"'
    if mt in text:
        text = text.replace(mt, '"Global\\\\NTPClientSingleInstance_E2E"')
    else:
        raise SystemExit("未找到 MUTEX_NAME 字面量，无法隔离互斥体")

    if OLD_MODE:   # 反向验证：把修复加上的两个 flag 去掉，还原旧写法
        new = "menu, win32con.TPM_LEFTALIGN | win32con.TPM_RETURNCMD | win32con.TPM_NONOTIFY,"
        old = "menu, win32con.TPM_LEFTALIGN,"
        if new not in text:
            raise SystemExit("未在源码中找到修复后的写法，无法做反向验证")
        text = text.replace(new, old)
        print("[e2e] 已还原为旧写法（去掉 TPM_RETURNCMD / TPM_NONOTIFY）", flush=True)

    io.open(dst, "w", encoding="utf-8", newline="").write(text)

    # 隔离配置：指向 TEST-NET-1（不可路由网段），同步必失败 → 绝不改写本机时钟；
    # caption 用独立名字，避免与现场实例的主窗口重名、导致 FindWindow 认错窗口。
    ini = ("[Time]\n"
           "ntpserver=192.0.2.1\n"
           "synctime=3600\n"
           "timeOffset=0\n"
           "caption={}\n"
           "\n[Center]\n"
           "address=\n"
           "key=\n"
           "enable=0\n").format(MAIN_TITLE_TEST)
    with open(os.path.join(WORK, "System.ini"), "w", encoding="gbk") as f:
        f.write(ini)
    return dst


def drive_menu_and_judge(tray_hwnd, main_title, alive, label):
    """投递托盘右键 → 在真实弹菜单里选『退出』→ 判定。

    alive() 返回"目标实例是否还活着"；label 用于断言文案。
    缺陷的特征有两个：① 进程不死；② 主窗口被弹出来（因为返回值 1 命中了"显示主界面"）。
    """
    threading.Thread(target=press_second_item, daemon=True).start()
    win32gui.PostMessage(tray_hwnd, 0x0400 + 20, 0, win32con.WM_RBUTTONUP)   # 0x414 = Tray.WM_TRAY
    print("[e2e] 已向托盘窗口投递右键，并在弹菜单中选中第 2 项（退出）", flush=True)

    if EXPECT_EXIT:
        exited = wait_for(lambda: not alive(), 15, "%s 在 15 秒内没有结束" % label)
        check("选中『退出』后 %s 真的结束了" % label, exited,
              "实际：仍在运行" if not exited else "")
    else:
        # 反向/现场模式：期望"退不掉"，并抓住缺陷特征（主窗口被弹出）
        time.sleep(6)
        check("%s **没有**被结束（缺陷已复现）" % label, alive(),
              "实际：进程竟然结束了" if not alive() else "")
        hwnd_main = win32gui.FindWindow(None, main_title)
        vis = False
        if hwnd_main:
            vis = wait_for(lambda: bool(win32gui.IsWindowVisible(hwnd_main)), 6,
                           "主窗口未变为可见")
        check("缺陷特征：点『退出』反而把主窗口弹了出来（走成了『显示主界面』）", vis,
              "主窗口 hwnd=%s 可见=%s" % (hwnd_main, vis))


def main():
    mode = "针对正在运行的现场实例" if LIVE else ("旧写法(反向验证)" if OLD_MODE else "已修复")
    print("=" * 68, flush=True)
    print("E2E 托盘菜单「退出」 模式=%s（期望：%s）"
          % (mode, "进程真的结束" if EXPECT_EXIT else "进程**退不掉**"), flush=True)
    print("=" * 68, flush=True)

    if not os.path.exists(PY32):
        print("[e2e] 找不到 32 位解释器 %s（客户端需要 tkinter）" % PY32, flush=True)
        return 2

    # ---------------- 模式三：针对正在运行的现场实例 ----------------
    if LIVE:
        pids = client_pids()
        if not pids:
            print("[e2e] 当前没有 NTPClient.exe 在运行，无法做现场复现（跳过）", flush=True)
            return 0
        print("[e2e] 现场实例 PID=%s" % pids, flush=True)
        tray = find_tray_window()
        check("现场实例处于托盘驻留状态（托盘窗口存在）", bool(tray), "hwnd=%s" % tray)
        if not tray:
            return 1
        before = set(pids)
        drive_menu_and_judge(tray, MAIN_TITLE_LIVE,
                             lambda: bool(set(client_pids()) & before), "现场实例")
        print("[e2e] 注意：本次只发消息、未结束该实例；它仍在运行。", flush=True)
    # ---------------- 模式一/二：自建实例 ----------------
    else:
        # 环境守卫：不干扰现场自启动配置
        out3 = _run_win(["schtasks", "/query", "/TN", "NTPClientAutoStart"]).stdout or ""
        if "NTPClientAutoStart" in out3:
            print("[e2e] 本机已存在 NTPClientAutoStart 计划任务，跳过（避免自启动自检改动现场配置）",
                  flush=True)
            return 0
        script = prepare()
        logp = os.path.join(WORK, "stdout.log")
        logf = open(logp, "wb")
        proc = subprocess.Popen([PY32, "-u", script, "--silent"], cwd=WORK,
                                stdout=logf, stderr=subprocess.STDOUT)
        print("[e2e] 客户端已启动 PID=%d（--silent，只在托盘驻留）" % proc.pid, flush=True)
        try:
            ok = wait_for(lambda: find_tray_window() != 0, 40, "客户端未创建托盘窗口")
            check("客户端进入托盘驻留（托盘窗口已建立）", ok, "")
            if not ok:
                return 1
            time.sleep(1.5)   # 等托盘图标注册完成，否则右键消息可能早于图标就绪
            drive_menu_and_judge(find_tray_window(), MAIN_TITLE_TEST,
                                 lambda: proc.poll() is None, "测试实例")
        finally:
            if proc.poll() is None:
                print("[e2e] 收尾：强制结束测试实例", flush=True)
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                               capture_output=True, timeout=20)
                time.sleep(1.0)
            logf.close()
            if os.path.exists(logp):
                tail = open(logp, "rb").read().decode("utf-8", "replace")[-1200:]
                if tail.strip():
                    print("[e2e] 客户端日志尾部：\n%s" % tail, flush=True)

    print("\n" + "=" * 68, flush=True)
    print("通过 %d 项，失败 %d 项" % (len(PASSED), len(FAILED)), flush=True)
    for name, detail in FAILED:
        print("  · 失败：%s %s" % (name, detail), flush=True)
    print("=" * 68, flush=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
