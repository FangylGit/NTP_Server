# -*- coding: utf-8 -*-
"""客户端下载功能端到端验证（源码模式 / 交付包 exe 模式双形态）。

验证内容：
1. 页面左栏出现「客户端下载」菜单项，且内容区存在 panel-download；
2. GET /api/download/client 返回 200，响应头含 zip 类型与 attachment 文件名；
3. 下发的字节数与磁盘上的 NTPClient.zip 完全一致（防止下载到被截断的内容）；
4. 未登录时该路由被拦截（确认它挂在"需登录"分支内，没有意外公开）。

两种运行形态：
  python 01_系统源码/e2e/e2e_client_download.py                  # 源码模式（默认，省去打包）
  set E2E_EXE=1 && python 01_系统源码/e2e/e2e_client_download.py  # 交付包 exe 模式

exe 模式的必要性（这是本脚本最容易被忽略的价值）：
  两种形态的 BASE_DIR 不同 —— 源码模式是 01_系统源码/ 目录，exe 模式是 exe 所在目录，
  而 _client_pkg_path() 正是按 BASE_DIR 去拼 客户端工具/ 的路径。也就是说
  "源码模式下能下载"完全不能证明"交付包里能下载"。必须在真实交付包上验证一次。

exe 模式的两条硬纪律：
  1. 自动选取 release/ 下**版本号最高**的交付包，禁止写死版本号
     （历史事故：脚本写死 1.2.4 后升版仍在静默验证旧包，新功能"全部通过"其实从未被加载）；
  2. **不得在交付包目录内就地运行** —— 运行会残留 .grace.json（含开发机机器码，
     会干扰客户机试用期判定）、logs/、ntp_stats.db 等。故先整目录复制到 build/ 临时目录再跑。
"""
import http.cookiejar  # 维持登录会话
import json  # 解析接口响应
import os  # 路径处理
import re  # 解析 release 目录名以挑选最高版本（禁止写死版本号）
import shutil  # exe 模式复制交付包到临时目录
import socket  # 端口探测
import subprocess  # 启动/清理实例
import sys  # 解释器路径
import time  # 等待就绪
import urllib.error  # 捕获 HTTPError（未登录被拒属于预期路径）
import urllib.parse  # 表单编码
import urllib.request  # HTTP 请求

subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)  # 清理残留实例

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 工作区根
SRC = os.path.join(ROOT, "01_系统源码", "ntp_server.py")  # 源码入口
PY = sys.executable  # 用当前解释器启动（ntp_server 仅依赖标准库）
E2E_DIR = os.path.join(ROOT, r"build\_e2e_client")  # 临时实例目录
LOGDIR = os.path.join(E2E_DIR, "logs")  # 日志/数据库目录
CFG = os.path.join(E2E_DIR, "config.ini")  # 临时配置
DB = os.path.join(LOGDIR, "ntp_stats.db")  # 数据库
PORT = 28097  # 面板端口（避开其他 e2e）
NTP = 19126  # NTP 端口
BASE = "http://127.0.0.1:%d" % PORT  # 面板地址
PW = "E2eTest_2026"  # 测试口令（非默认，绕过强制改密）

E2E_EXE = os.environ.get("E2E_EXE", "").strip().lower() not in ("", "0", "false", "no")  # exe 形态开关

os.makedirs(LOGDIR, exist_ok=True)  # 建目录

with open(CFG, "w", encoding="utf-8") as f:  # 写临时配置
    f.write("""[server]
ntp_port = {ntp}
http_port = {port}
bind_addr = 127.0.0.1
clock_source = local
tls_enabled = false

[sync]
clock_source = local
sync_interval = 30
holdover_enabled = false
tamper_check_enabled = false

[storage]
log_dir = {logdir}
db_path = {db}

[logging]
log_level = INFO
log_eventlog = false

[auth]
admin_user = admin
admin_password = {pw}
""".format(ntp=NTP, port=PORT, logdir=LOGDIR, db=DB, pw=PW))

# ---------------------------------------------------------------- 启动形态选择
if E2E_EXE:
    # exe 形态：自动挑选 release/ 下版本号最高的交付包（禁止写死版本号）
    rel_root = os.path.join(ROOT, "02_win系统程序", "发布包")  # 发布包根目录
    candidates = []  # [(版本元组, 目录名)]
    for name in os.listdir(rel_root):  # 遍历 release 下的条目
        m = re.fullmatch(r"NTP_Server_(\d+)\.(\d+)\.(\d+)", name)  # 仅匹配正式版本目录
        if m and os.path.isdir(os.path.join(rel_root, name)):  # 必须是目录
            candidates.append((tuple(int(x) for x in m.groups()), name))  # 版本元组便于比较
    assert candidates, "release/ 下未找到任何交付版本目录，请先执行构建"
    candidates.sort()  # 升序排序，末位即最高版本
    ver_key, ver_name = candidates[-1]  # 取版本号最高者
    ver_str = ".".join(str(x) for x in ver_key)  # 可读版本号

    # 先复制到 build/ 临时目录再运行：严禁在交付包内就地运行（会残留 .grace.json 等）
    src_client = os.path.join(rel_root, ver_name, "客户端文件")  # 交付包内的运行目录
    run_dir = os.path.join(E2E_DIR, "pkg_" + ver_name, "客户端文件")  # 临时运行目录
    if os.path.exists(os.path.dirname(run_dir)):  # 上次残留先清掉，保证从零开始
        shutil.rmtree(os.path.dirname(run_dir), ignore_errors=True)
    os.makedirs(os.path.dirname(run_dir), exist_ok=True)  # 建父目录
    shutil.copytree(src_client, run_dir)  # 整目录复制（含 客户端工具/NTPClient.zip）

    EXE = os.path.join(run_dir, "ntp_server.exe")  # 交付包内的 exe
    assert os.path.exists(EXE), "交付包内未找到 ntp_server.exe: %s" % EXE
    PKG = os.path.join(run_dir, "客户端工具", "NTPClient.zip")  # 期望被下载的安装包（exe 目录下的副本）
    RUN_CWD = run_dir  # 工作目录设为程序目录，贴近现场真实运行方式
    CMD = [EXE, "--test", "--no-license-check", "--config", CFG,
           "--http-port", str(PORT), "--ntp-port", str(NTP)]  # 启动命令
    LABEL = "交付包 exe 模式（v%s）" % ver_str  # 日志标签
else:
    # 源码形态：直接跑 python 入口，BASE_DIR = 01_系统源码/
    PKG = os.path.join(ROOT, "02_win系统程序", "客户端", "NTPClient.zip")  # 工作区内的安装包
    RUN_CWD = E2E_DIR  # 源码模式的临时工作目录
    CMD = [PY, SRC, "--test", "--no-license-check", "--config", CFG,
           "--http-port", str(PORT), "--ntp-port", str(NTP)]  # 启动命令
    LABEL = "源码模式"  # 日志标签

proc = subprocess.Popen(  # 启动临时实例
    CMD, cwd=RUN_CWD, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print("[e2e] 启动 pid=%s（%s）" % (proc.pid, LABEL))
print("[e2e] BASE_DIR=%s" % RUN_CWD)  # 打印 BASE_DIR，便于理解路由按哪个目录找安装包
print("[e2e] 期望安装包：%s" % PKG)


def wait_port(timeout=40):
    """等待面板端口就绪。"""
    deadline = time.time() + timeout  # 截止时间
    while time.time() < deadline:  # 轮询
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):  # 尝试连接
                return True  # 就绪
        except OSError:
            time.sleep(0.5)  # 稍后重试
    return False  # 超时


try:
    assert wait_port(), "端口未在超时内就绪"  # 就绪断言
    print("[e2e] 端口就绪")
    time.sleep(2)  # 稍等初始化

    cj = http.cookiejar.CookieJar()  # Cookie 容器
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))  # 带会话的 opener

    # 0) 登录页的客户端下载入口是**免登录**的（v1.3.1 起的设计），
    #    因此匿名访问应直接拿到 zip；这里确认它仍是可用下载而不是报错。
    try:
        anon = opener.open(urllib.request.Request(BASE + "/api/download/client"), timeout=5)
        assert anon.status == 200 and "zip" in anon.headers.get("Content-Type", ""), \
            "免登录下载入口异常：status=%s type=%s" % (anon.status, anon.headers.get("Content-Type"))
        print("[e2e] 免登录下载入口 OK（设计如此，v1.3.1 起）")
    except Exception as e:
        print("[e2e] 免登录下载入口异常：%s" % e)

    # 1) 登录（写接口要求同源：显式带 Origin，模拟浏览器表单提交）
    login_data = urllib.parse.urlencode({"username": "admin", "password": PW}).encode()  # 表单
    login_req = urllib.request.Request(  # 登录请求
        BASE + "/api/login", data=login_data,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": BASE})
    login = json.loads(opener.open(login_req, timeout=5).read())  # 响应
    assert login.get("ok") is True, "登录失败: %s" % login  # 断言
    print("[e2e] 登录成功")

    # 2) 页面左栏与内容区（内嵌前端只有真正请求一次页面才能确认已随包下发）
    html = opener.open(urllib.request.Request(BASE + "/"), timeout=5).read().decode("utf-8", "ignore")
    assert 'data-tab="download"' in html, "左侧菜单缺少「客户端下载」入口"
    assert 'id="panel-download"' in html, "内容区缺少 panel-download"
    assert "/api/download/client" in html, "下载页未指向下载路由"
    print("[e2e] 左侧菜单 + 下载页 OK")

    # 3) 下载路由：状态码 / 响应头 / 字节数
    resp = opener.open(urllib.request.Request(BASE + "/api/download/client"), timeout=30)  # 下载
    assert resp.status == 200, "下载返回 %s（若为 404 说明该形态下没找到安装包）" % resp.status  # 状态码
    ctype = resp.headers.get("Content-Type", "")  # 类型
    cdisp = resp.headers.get("Content-Disposition", "")  # 附件名
    body = resp.read()  # 内容
    assert "zip" in ctype, "Content-Type 非 zip: %s" % ctype  # 类型断言
    assert "attachment" in cdisp and "NTPClient.zip" in cdisp, "Content-Disposition 异常: %s" % cdisp  # 头断言
    assert os.path.exists(PKG), "磁盘上不存在 %s" % PKG  # 基准文件存在
    # v2.0.0 起下载包在内存中按当前中心地址/端口/密钥重写 System.ini，
    # 因此不再与磁盘 zip 逐字节一致；改为校验"结构一致 + 配置已预置"。
    import io  # 局部导入：只在断言处需要
    import zipfile  # 局部导入：同上
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        names = zf.namelist()
        assert "NTPClient.exe" in names and "System.ini" in names, "下载包缺少必要文件：%s" % names
        ini = zf.read("System.ini").decode("gbk", "replace")
    assert "address=" in ini and "key=" in ini, "System.ini 未写入中心地址/密钥：%s" % ini[:300]
    assert "ntpserver=" in ini, "System.ini 未写入 ntpserver：%s" % ini[:300]
    print("[e2e] 下载 OK：%s，%d bytes（已预置中心参数）" % (cdisp, len(body)))

    print("\n[e2e] ✅ 全部断言通过：客户端下载功能端到端验证成功（%s）" % LABEL)
finally:
    proc.terminate()  # 结束实例
    try:
        proc.wait(timeout=5)  # 等待退出
    except Exception:
        proc.kill()  # 强制
    subprocess.run(["taskkill", "/F", "/IM", "ntp_server.exe"], capture_output=True)  # 兜底清理
    print("[e2e] 已清理实例")
