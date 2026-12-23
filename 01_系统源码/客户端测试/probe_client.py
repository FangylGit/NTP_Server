# -*- coding: utf-8 -*-
"""客户端行为探针：用实验证实两处疑似缺陷（只读，绝不修改本机时钟）。

验证目标
  A. 自动同步是否真的按 interval 重复触发？
     预期（若缺陷成立）：22 秒内只发出 1 次 UDP 请求 —— 界面倒计时在"撒谎"。
  B. 对"荒谬偏差"是否有护栏？
     预期（若缺陷成立）：服务器谎报 +31 年，客户端照单全收并写入。

安全措施（关键）
  把 ntp_client.set_system_time 替换为「只记录参数、不写时钟」的桩函数，
  因此本探针**绝不会**改动本机真实时间。NTP 端口也改为 19123（非特权端口），
  指向本机自建的假服务器，不产生任何外网流量。
"""
import os
import socket
import struct
import sys
import threading
import time
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))  # 本脚本目录（01_系统源码/客户端测试）
SRC = os.path.join(os.path.dirname(HERE), "客户端")  # 客户端源码目录（01_系统源码/客户端）

PROBE_PORT = 19123  # 探针使用的 NTP 端口（非 123，避免占用与提权）
# 谎报偏移取 +2 亿秒（约 6.3 年）。上限受 NTP 时戳字段限制：它是 32 位无符号秒，
# 相对 1900 年最大约到 2036 年，故 2026 年下最多只能再加约 3e8 秒（超了会 struct 溢出）。
SHIFT = 200_000_000.0
OBSERVE_SEC = 22  # 观察时长（秒）
INTERVAL = 5  # 客户端同步间隔（秒）—— 22 秒内若正常应触发 4~5 次

hits = []  # 假服务器收到请求的时刻
write_calls = []  # 客户端尝试写入系统时钟的目标时间（桩记录，不真写）

# ---- 载入客户端模块（不经 sys.path 导入，避免与同名包冲突） ----
spec = importlib.util.spec_from_file_location("ntp_client_probe", os.path.join(SRC, "ntp_client.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

mod.NTP_PORT = PROBE_PORT  # 改端口：让 query_ntp 发往本机假服务器
# 配置路径改指临时文件：探针绝不读写源码目录里的 System.ini（现场配置不容被测试影响）
mod.INI_PATH = os.path.join(tempfile.gettempdir(), "ntpcli_probe_System.ini")
mod.Tray = lambda *a, **k: None  # 桩掉托盘：避免测试时弹出托盘图标
mod.set_system_time = lambda ts: (write_calls.append(ts), True)[1]  # 桩掉校时：绝不改真实时钟
# 桩掉"开机自启动完好性校验"：它会读写**真实的计划任务**，探针必须做到零系统副作用。
# 若不桩，本机若恰好存在一份部署好的 NTPClientAutoStart 任务，探针可能把它改掉。
mod.ensure_autostart_intact = lambda: None


class _NoopCenterLink:
    """替身：让探针完全不与中心通信（哪怕源码目录里恰好留了一份配好中心的 System.ini）。"""

    def __init__(self, cfg, on_config_applied=None):
        self.cfg = cfg  # 保留引用，保持与真实对象一致的属性
        self.last_ok_at = None  # 界面不会显示"中心在线"
        self.active = False  # 标记为未启用

    def start(self):
        pass  # 不启动心跳线程

    def stop(self):
        pass


mod.CenterLink = _NoopCenterLink  # 替换通信类

import tkinter as tk  # noqa: E402  （tkinter 必须在替换桩之后导入使用）


def fake_ntp_server():
    """本机假 NTP 服务器：按标准应答，但时间被故意设为 now + SHIFT。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PROBE_PORT))
    s.settimeout(0.5)
    end = time.time() + OBSERVE_SEC + 5
    while time.time() < end:
        try:
            data, addr = s.recvfrom(512)
        except socket.timeout:
            continue  # 没请求就继续等
        except OSError:
            break
        hits.append(time.time())
        t = time.time() + SHIFT + mod.NTP_DELTA  # 谎报的时间（NTP 纪元）
        sec, frac = int(t), int((t % 1) * 2 ** 32)
        resp = bytearray(48)
        resp[0] = (0 << 6) | (4 << 3) | 4  # LI=0, VN=4, Mode=4（服务器）
        resp[1] = 2  # Stratum=2（非 0，避免被当作 Kiss-o'-Death）
        resp[24:32] = data[40:48]  # Originate = 客户端发送时刻，原样回显
        resp[32:40] = struct.pack("!II", sec, frac)  # Receive Timestamp
        resp[40:48] = struct.pack("!II", sec, frac)  # Transmit Timestamp
        s.sendto(bytes(resp), addr)
    try:
        s.close()
    except OSError:
        pass


def main():
    print("=" * 62)
    print("客户端行为探针（不修改本机时钟、不触碰系统计划任务）")
    print("=" * 62)
    print("假服务器偏移 : %+.0f 秒（约 %.1f 年）" % (SHIFT, SHIFT / 86400 / 365))
    print("同步间隔设置 : %d 秒   观察时长: %d 秒" % (INTERVAL, OBSERVE_SEC))
    print()

    threading.Thread(target=fake_ntp_server, daemon=True).start()  # 起假服务器
    time.sleep(0.4)  # 等端口绑定完成

    root = tk.Tk()  # 主窗口（隐藏，不干扰）
    root.withdraw()
    app = mod.App(root)  # 构建客户端
    app.ent_server.delete(0, "end")  # 指向本机假服务器
    app.ent_server.insert(0, "127.0.0.1")
    app.ent_interval.delete(0, "end")  # 间隔改为探针设定值
    app.ent_interval.insert(0, str(INTERVAL))

    deadline = time.time() + OBSERVE_SEC
    while time.time() < deadline:  # 驱动 tkinter 事件循环（after 回调靠它执行）
        try:
            root.update()
        except tk.TclError:
            break
        time.sleep(0.05)

    print("--- 结果 ---")
    n_hits = len(hits)
    print("A. UDP 请求次数      : %d" % n_hits)
    if hits:
        print("   各次请求相对时刻  : %s" % [round(h - hits[0], 1) for h in hits])
    expected = OBSERVE_SEC // INTERVAL
    if n_hits >= 3:
        print("   >>> 判定：【已修复】自动同步按间隔重复触发（期望约 %d 次，实测 %d 次）。"
              % (expected, n_hits))
        print("       界面「距下次自动同步 N 秒」倒计时与实际行为一致。")
    elif n_hits == 0:
        print("   >>> 判定：一次都没发出 —— 客户端根本没在工作，需另查（防火墙/端口/启动异常）。")
    else:
        print("   >>> 判定：仍未按间隔重复触发（期望约 %d 次，实测 %d 次）。" % (expected, n_hits))

    print()
    n_write = len(write_calls)
    print("B. 被接受并写入的校时次数: %d" % n_write)
    if write_calls:
        delta = write_calls[0] - time.time()
        print("   写入目标与本机之差: %+.1f 秒（约 %.1f 年）" % (delta, delta / 86400 / 365))
        print("   >>> 判定：护栏【未生效】，荒谬偏差被照单全收（不应出现）。")
    else:
        print("   >>> 判定：【已修复】荒谬偏差被护栏拦截，未写入本机时钟。")
    print("   最近一次同步状态  : %s" % app.last_result)

    print()
    print("=" * 62)
    try:
        app._quit = True  # 停掉刷新循环
        root.destroy()
    except Exception:
        pass


if __name__ == "__main__":
    main()
