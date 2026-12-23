# -*- coding: utf-8 -*-
"""把客户端测试脚本纳入常规 pytest 门禁（v1.6.6 新增）。

【为什么要包一层】
客户端的测试脚本（01_系统源码/客户端测试/test_client_center.py）原本只能手工跑：
它需要**完整安装的** 32 位 Python（托管解释器没带 tkinter，导入客户端源码会失败）。
于是"客户端侧改了代码、客户端测试没跑"就成了盲区 —— 而客户端是现场无人值守跑的，
一旦心跳报文格式改了字段（比如本次新增的 mac），服务端收不到就是静默失效。

本文件做两件事：
  1. 探测能否运行客户端测试（能否 import tkinter / win32api）；
  2. 能跑就跑，并把它的输出摘要带进 pytest 的失败信息里。

跑不了时**显式 skip 并写明原因**（不是静默跳过）：至少让人知道
"客户端测试这次没跑"，而不是误以为"测试全绿 = 客户端也验证过了"。
"""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CLIENT_TEST = os.path.join(ROOT, "01_系统源码", "客户端测试", "test_client_center.py")
CLIENT_SRC = os.path.join(ROOT, "01_系统源码", "客户端", "ntp_client.py")


def _client_test_runnable():
    """返回 (能否运行, 原因)。"""
    if not os.path.exists(CLIENT_TEST):
        return False, "客户端测试脚本不存在：%s" % CLIENT_TEST
    # tkinter / win32api 是客户端源码的导入期依赖，缺了就加载不了
    probe = "import tkinter, win32api"
    r = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True)
    if r.returncode != 0:
        return False, ("当前解释器缺 tkinter/win32api（%s）—— "
                       "客户端测试需要**完整安装**的 32 位 Python" % (r.stderr or "").strip()[:120])
    return True, ""


def test_client_center_tests_pass():
    """客户端集中管理单测必须全过（含本次新增的 MAC 上报断言）。"""
    ok, reason = _client_test_runnable()
    if not ok:
        pytest.skip(reason)
    # 强制子进程以 UTF-8 输出（-X utf8 + PYTHONIOENCODING），否则 Windows 控制台
    # 默认 GBK 输出的中文摘要会被解码成乱码，导致 "失败 0 项" 断言误报失败。
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    r = subprocess.run([sys.executable, "-X", "utf8", CLIENT_TEST], capture_output=True,
                       text=True, encoding="utf-8", errors="replace", env=env)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        # 把失败明细带进 pytest 的输出，便于直接定位
        tail = "\n".join(out.strip().splitlines()[-25:])
        pytest.fail("客户端测试未通过（退出码 %d）：\n%s" % (r.returncode, tail))
    assert "失败 0 项" in out, "客户端测试输出异常：\n%s" % out.strip()[-1500:]


def test_client_heartbeat_payload_includes_mac():
    """心跳报文里必须带 mac 字段（服务端据此落库；缺了就是静默失效）。

    这条独立于上面的整体测试：它是本次功能的核心契约，
    且**不依赖 tkinter**（只做静态检查），任何环境下都能跑。
    """
    if not os.path.exists(CLIENT_SRC):
        pytest.skip("客户端源码不存在：%s" % CLIENT_SRC)
    src = open(CLIENT_SRC, encoding="utf-8").read()
    assert '"mac": local_mac()' in src, \
        "心跳 payload 里没有 mac 字段（客户端源码：%s）" % CLIENT_SRC
    assert "def local_mac(" in src, "客户端源码里没有 local_mac() 函数"
    # 取不到时必须回填空串而不是抛异常 —— 心跳线程不能因采集 MAC 失败而挂掉
    assert "return mac" in src, "local_mac() 缺少返回路径"


def test_client_build_declares_win32com_hidden_import():
    """客户端打包必须显式声明 win32com.client 的 hidden-import。

    【为什么这条必须机械化】
    ntp_client.py 里 `import win32com.client` 是**函数体内延迟导入**
    （在 _mac_via_wmi 里），PyInstaller 的静态分析扫不到它。
    不显式声明 --hidden-import，打包出来的 exe 里就没有 win32com ——
    现场表现是"客户端上报的 MAC 永远是空的"，而且**没有任何报错**
    （_mac_via_wmi 把异常吞了，_mac_via_uuid 兜底取到的是虚拟网卡的 MAC）。

    这类缺陷只在"打包后到现场"才暴露，故在发版前拦住。
    """
    build_py = os.path.join(ROOT, "01_系统源码", "客户端", "build_client.py")
    if not os.path.exists(build_py):
        pytest.skip("客户端打包脚本不存在：%s" % build_py)
    src = open(build_py, encoding="utf-8").read()
    assert '"win32com.client"' in src, \
        "build_client.py 未声明 win32com.client 的 hidden-import（打包后客户端取不到 MAC）"
    # 顺带确认原有的几个延迟导入依赖没被改掉
    for mod in ("win32api", "win32gui", "win32con"):
        assert '"%s"' % mod in src, "build_client.py 丢了 %s 的 hidden-import" % mod
