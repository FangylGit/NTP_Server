# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】把上面那个客户端"打包成可下载文件"的脚本
# ======================================================================
# 开发者改完客户端源码后运行它一次：把 .py 变成单个 exe、写入版本号、
# 放到升级包目录、再压缩成网页面板"客户端下载"用的 zip。
# 为什么版本号很重要：客户端靠比对版本号决定要不要升级，忘了升版本，
# 老终端就永远收不到新功能。
# 大致流程：打包 exe → 回读确认版本号写对了 → 复制到"升级包"目录
# → 组 zip → 检查产物齐不齐。
# 关键判断：必须用 32 位 Python（且自带界面库 tkinter）运行，否则打出来的
# 包会和其它 exe 架构不一致，或运行时直接缺组件报错。
# ======================================================================
"""打包 NTP 授时客户端：生成单文件 exe，并组装成供 Web 面板下载的 NTPClient.zip。

【为什么单独一个脚本】
本客户端与服务器 exe 同属交付物，二者都要求 32 位架构。把"打包 + 写版本资源 +
部署升级包 + 组装下载包"固化成脚本，可避免手工操作漏掉配置模板或使用说明，
也便于后续升级时一键重出包。

【用法】必须用 32 位解释器运行（与项目其余 exe 保持架构一致）：
    "C:\\Program Files (x86)\\Python314-32\\python.exe" 01_系统源码/客户端/build_client.py

    注意：解释器必须自带 tkinter（Windows 官方安装包默认包含）。某些精简版 /
    嵌入式发行版未带 tkinter，会报 "No module named 'tkinter'" —— 换回官方完整
    安装的 32 位 Python 即可（本机为 C:\\Program Files (x86)\\Python314-32）。

【产物】三个，缺一不可：
    客户端工具/NTPClient.exe        —— 单文件客户端（绿色免安装）
    客户端工具/NTPClient.zip        —— 供 Web 面板「客户端下载」页下载的压缩包
                                       内含 exe + System.ini 配置模板 + 使用说明.txt
    客户端文件/升级包/NTPClient.exe —— 供面板「客户端管理」页做 OTA 远程升级的升级包

【为什么必须给 exe 写版本资源（本项目最隐蔽的一个坑）】
服务端判断"中心有没有可下发的升级包"时，唯一手段是读升级包 exe 的 **Windows 版本资源**
（ntp_server.py 的 _client_pkg_info() → _win_file_version()）。如果 exe 没有版本资源：
    · 面板「客户端管理」页会一直显示"升级包：未部署"，
    · /api/client/upgrade 返回 404 client_pkg_missing，
    · 客户端永远不会被升级。
三个阶段**全都不报错**，只是安静地什么都不做 —— 极难定位。所以本脚本用
--version-file 显式写入版本资源，并在打包后**回读校验**（写进去 ≠ 写对了）。
版本号取自源码 CLIENT_VERSION 常量，杜绝"exe 版本与源码版本不一致"。
"""
import hashlib  # 复制/压缩后的回读校验
import os  # 路径处理
import shutil  # 目录清理
import subprocess  # 调用 PyInstaller
import sys  # 校验解释器位数
import zipfile  # 组装下载包

HERE = os.path.dirname(os.path.abspath(__file__))  # 本脚本目录（01_系统源码/客户端）
CODE_DIR = os.path.dirname(HERE)  # 01_系统源码/
ROOT_DIR = os.path.dirname(CODE_DIR)  # 工作区根
OUT_DIR = os.path.join(ROOT_DIR, "02_win系统程序", "客户端")  # 客户端成品目录（NTPClient.exe / NTPClient.zip）
sys.path.insert(0, CODE_DIR)  # 让服务端共享模块可被本打包脚本导入
import win_version  # 共享：读 exe 版本资源（与服务端/发版脚本同源）

SRC = os.path.join(HERE, "ntp_client.py")  # 客户端源码
DIST_EXE = os.path.join(OUT_DIR, "NTPClient.exe")  # 打包产物
ZIP_PATH = os.path.join(OUT_DIR, "NTPClient.zip")  # 下载包
WORK_DIR = os.path.join(ROOT_DIR, "build", "pyi_client")  # PyInstaller 中间产物
STAGE_DIR = os.path.join(ROOT_DIR, "build", "_client_stage")  # 组装 zip 的暂存目录
VERSION_FILE = os.path.join(WORK_DIR, "ntpclient_version.txt")  # 生成的版本资源文本（PyInstaller 读它）
# 升级包投放目录：工作区 02_win系统程序/服务端/ 即交付包内的「客户端文件」运行目录，
# 而服务端 client_upgrade_dir 默认值为相对目录「升级包」，因此把 exe 放在 02_win系统程序/服务端/升级包/ 下即与线上结构完全一致。
UPGRADE_DIR = os.path.join(ROOT_DIR, "02_win系统程序", "服务端", "升级包")

sys.dont_write_bytecode = True  # 不生成 __pycache__（本脚本会反复运行，避免在源码目录留缓存）
sys.path.insert(0, HERE)  # 把源码目录加入搜索路径
import ntp_client as client  # 仅用于读取常量：保证"使用说明"里的延迟秒数与代码始终一致

# 配置模板：默认指向本机 NTP 服务器，现场按实际 IP 修改即可
INI_TEMPLATE = """[Time]
;授时服务器地址（建议填写本 NTP 授时服务器的 IP，例如 192.168.1.100）
ntpserver=192.168.1.100
;同步间隔（秒）
synctime=30
;同步时增加或减少的秒数（0=不增减，负数为减少）
timeOffset=0
;程序标题
caption=NTP授时客户端
;========== 时间校准方式（v2.0.1 新增，一般无需改）==========
;是否启用平滑微调：1=小偏差慢慢调不跳变（推荐），0=关闭（每次同步直接跳，旧行为）
slewEnabled=1
;步进阈值（秒）：偏差超过它才跳一次，小于它一律慢慢调。默认 0.5
slewStepThreshold=0.5
;微调最大速度（ppm）：越大追得越快。默认 200，一般不用改
slewMaxPpm=200

[Center]
;========== 受中心集中管理（可选，默认不启用）==========
;填好下面的 address 与 key 两项后即自动接入中心，此后可由中心统一下发配置、
;远程升级客户端版本，无需再跑现场。两项都留空则本机独立运行，不受任何远程控制。
;中心服务器地址（填 NTP 授时服务器的 IP；留空=不启用集中管理）
address=
;中心 HTTP 端口（与服务器 config.ini 的 http_port 一致，默认 18080）
port=18080
;预共享密钥（必须与中心 config.ini 的 [client_mgmt] 段 psk 完全一致，否则心跳会被拒绝）
;出厂留空：从中心面板「客户端下载」取得的包会自动写入；手工解压部署时需填中心预共享密钥
key=
;是否启用与中心通信（1=启用，0=临时停用。注意：address 或 key 为空时即使为 1 也不会连接）
enable=1
;心跳间隔（秒）。中心可远程下发覆盖本值
heartbeat=60

[Identity]
;自定义注册名称（留空=使用计算机名；中心面板上可修改并下发，中心名称优先）
custom_name=

[NTPServer]
;内置 NTP 服务端（本机同时给下位设备报时）。1=启用 0=关闭，默认关闭
enabled=0
;监听端口（默认 123）
port=123

[Modbus]
;内置 Modbus TCP 服务端（PLC 读寄存器取时间）。1=启用 0=关闭，默认关闭
enabled=0
;监听端口（默认 5020）
port=5020
;从站地址（单元号）
unit_id=1
;保持寄存器起始地址
base_addr=0
"""

# 使用说明（随包交付，现场可直接打开）
README_TEMPLATE = """NTP 授时客户端 使用说明
========================================

一、安装
  1. 将本压缩包解压到任意目录（绿色免安装，无需注册表）；
  2. 目录中应包含：NTPClient.exe、System.ini、使用说明.txt。

二、运行
  1. 用鼠标右键点击 NTPClient.exe，选择"以管理员身份运行"；
     （校正系统时间属于高权限操作，不用管理员身份会提示"已获取时间，但校正失败"）
  2. 首次运行会自动按 System.ini 中的配置同步一次。

三、配置
  1. 在界面中可直接修改"NTP Server 地址"与"同步间隔（秒）"；
  2. 点「配置」按钮可打开配置窗口，保存后会写入同目录的 System.ini；
     （System.ini 中运维自己写的注释会被原样保留，程序不会抹掉）
  3. 点「手动」按钮可立即同步一次，并弹出本次同步的偏差与延迟。

四、开机自动启动（现场部署建议开启）
  1. 在界面最下方勾选「开机自动启动」，确认提示后即设置完成；
  2. 设置后，每次登录 Windows 会在约 %d 秒后自动在后台运行本程序，
     不弹出窗口，无需人工干预；双击右下角托盘图标即可打开界面；
  3. 再次点击取消勾选，即可撤销开机自动启动；
  4. 实现方式：勾选后会在 Windows「任务计划程序」中创建一个名为
     NTPClientAutoStart 的任务（登录时触发、以最高权限运行、无运行时长限制）。
     之所以采用计划任务，而不是"启动"文件夹或注册表自启动项：本程序需要管理员
     权限才能校时，后两种方式每次开机都会弹出权限确认框，现场无人值守无法接受。
  5. 若在「任务计划程序」中手动删除该任务，等效于取消开机自动启动。
  6. 程序每次启动都会自检该任务是否仍指向本程序，被误删或路径变更时会自动重建。

五、后台运行
  1. 关闭主窗口会最小化到系统托盘（右下角），继续按间隔自动授时；
  2. 右键托盘图标可选择"显示主界面"或"退出"。

六、受中心集中管理（可选，首次需人工配置一次）
  1. 推荐直接从中心面板「客户端下载」取得安装包（已自动写入中心地址与随机生成的预共享密钥）；
     如手工解压本压缩包部署，需打开 System.ini，在 [Center] 段填写两行：
         address = 中心服务器IP
         key     = 中心下发的预共享密钥
     （key 必须与中心服务器 config.ini 的 [client_mgmt] 段 psk 完全一致）
  2. 保存后重新启动本程序即可。之后中心面板的「客户端管理」页会出现本机，
     并可由中心统一下发服务器地址、同步间隔、心跳间隔等参数，无需再跑现场。
  3. 界面底部会显示"中心在线 / 中心未连接"，用于随时确认与中心的连通状态。
  4. 只想临时断开而不删除配置时，把 enable 改为 0 即可。

七、远程升级
  1. 中心管理员把新版 NTPClient.exe 放进服务器的「升级包」文件夹后，
     本机在下次心跳时会自动获知新版本；
  2. 升级由程序自动完成：下载 → 校验大小与 SHA256 → 替换自身 → 重新启动。
     升级过程中界面会自动关闭，几秒后新版自动运行，无需人工干预；
  3. **升级不改变程序路径与文件名**，因此"开机自动启动"设置继续有效；
  4. 若新版本启动失败，程序会自动回滚到升级前的旧版本，终端不会失联；
  5. 升级日志写在程序目录的 logs 文件夹下 client.log，可用记事本直接查看。

八、从中心面板下载的说明
  1. 从中心面板「客户端下载」页取得的压缩包，已自动写入本中心地址、面板端口
     与预共享密钥，解压后直接以管理员身份运行即可，无需修改任何参数；
  2. 因此安装包内含有预共享密钥，请只通过可信网络下载与分发；
  3. 若现场需要改中心地址，可在界面「更多设置…」或 System.ini 的 [Center] 段修改。

九、内置服务端（默认关闭）
  1. 本机可在对中心校时的同时，给下位设备报时：
     · NTP 服务端（UDP 123）：在 System.ini 的 [NTPServer] 段设 enabled=1；
     · Modbus TCP 服务端（TCP 5020）：在 [Modbus] 段设 enabled=1。
  2. Modbus 寄存器与中心一致：+0 年 +1 月 +2 日 +3 时 +4 分 +5 秒 +6 毫秒
     +7 星期 +8 告警状态字 +9 偏移(ms) +10 连续失败轮数 +11 状态码；
     从站地址 unit_id、起始地址 base_addr 均可在 [Modbus] 段配置。
  3. 开启后，客户端会在心跳中把"哪些设备来取过时间、取了多少次"上报给中心，
     中心「网络结构」页据此显示 上游 → 中心 → 客户端 → 下游设备 四层拓扑。

十、时间校准方式（v2.0.1 新增，重要）
  1. 默认启用"平滑微调"：偏差小于 0.5 秒时，程序不会把电脑时间瞬间拨过去，
     而是让时钟走得稍快或稍慢一点，在几分钟内慢慢追上标准时间，全程无跳变；
     这样数据库、日志、证书、定时任务都不会因为时间突然跳一下而出错。
  2. 只有偏差超过 0.5 秒（比如主板电池没电、开机时间错乱）才一次性校正，
     因为偏差太大靠慢慢调太慢了。
  3. 偏差小于 5 毫秒视为已对准，程序会恢复正常走时。
  4. 这三个参数在 System.ini 的 [Time] 段：slewEnabled（是否启用）、
     slewStepThreshold（步进阈值 0.5 秒）、slewMaxPpm（微调速度 200），一般无需修改。
  5. 若现场某些老软件必须看到"时间跳变"才认账，可把 slewEnabled 改为 0 退回旧行为。

十一、常见问题
  1. 提示"同步失败"：检查 System.ini 中的服务器地址是否可达，
     以及防火墙是否放行 UDP 123 端口；
  2. 提示"已获取时间，但校正失败"：请以管理员身份重新运行本程序；
  3. 提示"设置开机自动启动失败"：一般为权限不足，请以管理员身份运行后重试；
     若仍失败，可用系统「任务计划程序」手工创建（触发方式选"登录时"，
     操作填本程序完整路径，参数填 --silent，并勾选"使用最高权限运行"）；
  4. 同步间隔建议不小于 30 秒，过密会加重授时服务器负担；
  5. 界面显示"中心未连接"：确认 [Center] 段的 address/key 已填、中心服务已启动，
     且防火墙放行中心的 HTTP 端口；
  6. 提示"偏差超出可接受范围，已放弃本次校时"：说明取到的时间与本机相差超过
     24 小时，程序出于安全考虑拒绝写入时钟。请检查授时服务器是否正常。
""" % client.AUTOSTART_DELAY_SEC  # 延迟秒数直接取自代码常量，避免文档与实现脱节


def ensure_32bit():
    """校验当前解释器为 32 位，否则终止。

    原因：交付的 4 个服务器 exe 与客户端 exe 要求架构完全一致（现场仍有 32 位
    Windows）。历史上曾因换用 64 位解释器导致产物架构漂移，故此处硬性拦截。
    """
    if sys.maxsize > 2 ** 32:  # 64 位解释器的判定条件
        print("[错误] 当前为 64 位 Python，请改用 32 位解释器打包：")
        print('       "C:\\Program Files (x86)\\Python314-32\\python.exe" ' + os.path.abspath(__file__))
        sys.exit(2)  # 非零退出表示失败
    print("[环境] 解释器位数：32 位  OK")


def parse_version(text):
    """把版本字符串解析成 Windows 版本资源要求的四段整数元组。

    版本资源不接受 "1.2.12" 这种三段写法，必须是 (1, 2, 12, 0) 四段整数；
    末段固定补 0（Windows 的第四段是"编译号"，本项目不使用）。
    解析失败直接终止：宁可打包失败，也不要产出一个版本号为 0.0.0.0 的升级包
    —— 那种包会让中心认为"版本号读到了但不需要升级"，同样是静默失效。
    """
    parts = []  # 逐段收集数字
    for seg in str(text).split("."):  # 按点切分
        seg = seg.strip()  # 去掉可能的首尾空白
        if not seg.isdigit():  # 非纯数字：版本号写法有误
            print("[错误] 无法解析版本号 %r（应为 1.2.12 这样的数字形式）" % text)
            sys.exit(1)
        parts.append(int(seg))  # 转整数
    while len(parts) < 4:  # 不足四段则补 0
        parts.append(0)
    return tuple(parts[:4])  # 只取前四段


def write_version_file(version):
    """生成 PyInstaller 的版本资源文本文件，返回其路径。

    PyInstaller 的 --version-file 参数接受一个"Python 表达式"文本，内部用裸 eval()
    还原成 VSVersionInfo 对象（见 PyInstaller/utils/win32/versioninfo.py 的
    load_version_info_from_text_file）。因此这里直接用官方 API 组装对象、再用 str()
    序列化，格式绝对不会写错（官方 pyi-grab_version 也是写 str()）。
    刻意不手工拼这段文本：字段名写错一个字母，eval 出来仍是合法对象但内容不对，
    而 Windows 读取时不会报错 —— 又是同一种"静默失效"。
    """
    try:  # 官方 API 只在打包环境可用（需要 PyInstaller 与 pywin32）
        from PyInstaller.utils.win32.versioninfo import (  # noqa: E402  延迟导入
            VSVersionInfo, FixedFileInfo, StringFileInfo, StringTable, StringStruct,
            VarFileInfo, VarStruct,
        )
    except ImportError as e:  # 缺 PyInstaller/pywin32 时给出可操作的提示
        print("[错误] 无法导入 PyInstaller 版本资源模块：%s" % e)
        print('       请在 32 位解释器上安装：'
              '"C:\\Program Files (x86)\\Python314-32\\python.exe" -m pip install pyinstaller pywin32')
        sys.exit(1)

    quad = parse_version(version)  # 四段式版本号
    dot4 = "%d.%d.%d.%d" % quad  # 展示用四段字符串（与 exe 属性页一致）

    info = VSVersionInfo(  # 组装完整的版本资源结构
        ffi=FixedFileInfo(  # 固定信息块：文件版本 / 产品版本
            filevers=quad,  # 文件版本（资源管理器"详细信息"里读到的那一项）
            prodvers=quad,  # 产品版本
            mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0),
        ),
        kids=[
            StringFileInfo([  # 字符串信息块：语言与代码页用 "080404b0"（简体中文 + UTF-16）
                StringTable("080404b0", [
                    StringStruct("CompanyName", ""),  # 刻意留空：客户端为甲方自用，不写入厂商信息
                    StringStruct("FileDescription", "NTP 授时客户端"),
                    StringStruct("FileVersion", dot4),
                    StringStruct("InternalName", "NTPClient"),
                    StringStruct("LegalCopyright", ""),  # 同上，不写版权署名
                    StringStruct("OriginalFilename", "NTPClient.exe"),
                    StringStruct("ProductName", "NTP 授时客户端"),
                    StringStruct("ProductVersion", dot4),
                ]),
            ]),
            VarFileInfo([VarStruct("Translation", [0x0804, 1200])]),  # 声明语言/代码页（必须带）
        ],
    )

    os.makedirs(WORK_DIR, exist_ok=True)  # 确保中间目录存在
    with open(VERSION_FILE, "w", encoding="utf-8") as f:  # str() 即 PyInstaller 能 eval 的文本
        # 必须用 str(info) 而**不是** repr(info)：PyInstaller 6.x 起 repr() 会输出
        # "versioninfo.VSVersionInfo(...)" 这种带模块名前缀的形式，而 PyInstaller 内部
        # 是裸 eval() 读这个文件的，前缀名在 eval 作用域里并不存在，会直接抛
        # NameError → "Failed to deserialize VSVersionInfo"。官方 pyi-grab_version
        # 写文件用的正是 str(info)，这里与官方保持一致（本项目 6.22.2 实测验证）。
        f.write(str(info))
    print("[版本] 版本资源已生成：%s（版本号 %s）" % (VERSION_FILE, dot4))
    return VERSION_FILE


def read_exe_version(path):
    """读回 exe 版本（薄封装，真正实现在服务端共享模块 win_version.py）。

    打包脚本、发版脚本、服务端运行时共用同一份读取代码，"这里校验通过"
    才等于"服务端将来能识别升级包"。保留本函数名是因为下方校验直接调用它。
    """
    return win_version.read_pe_version_quad(path)


def run_pyinstaller(version_file):
    """调用 PyInstaller 生成单文件、要求管理员权限、带版本资源的 exe。

    子系统使用 console（启动后由程序自身立即隐藏控制台窗口）：
    本机安全组件会改写窗口版引导器，详见下方参数处的说明。
    """
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",  # 单文件
        # 【为什么用 console 而不是 noconsole（v2.0.0 现场实测）】
        # 本机安全组件会在**窗口版（runw）PyInstaller exe 启动瞬间**改写文件：
        # 文件头被清零、长度少 36,352 字节，随后 Windows 报"文件或目录损坏"。
        # 对照实验：同样的代码用 console 版引导器（run.exe）启动后文件完全不变。
        # 因此改用 console 子系统，并在 main() 第一行立即隐藏控制台窗口，
        # 界面表现与 noconsole 一致，但不再被该组件误伤。
        "--console",
        "--uac-admin",  # 清单中要求管理员权限（校时需要）
        "--name", "NTPClient",  # 产物名
        "--version-file", version_file,  # 写入 exe 版本资源（服务端据此识别升级包）
        "--hidden-import", "win32api",  # 源码中为延迟导入，显式声明保证被打包
        "--hidden-import", "win32gui",
        "--hidden-import", "win32con",
        "--hidden-import", "win32security",
        # win32com.client 用于 WMI 查本机网卡的 MAC（local_mac 的主方案）。
        # 它在 ntp_client.py 里是**函数体内延迟导入**，PyInstaller 的静态分析扫不到，
        # 不显式声明就会被打包漏掉 —— 现场表现是"客户端上报的 MAC 永远是空的"，
        # 且 exe 里没有任何报错（因为 except 分支把异常吞了）。
        "--hidden-import", "win32com.client",
        "--hidden-import", "win32com",
        "--distpath", OUT_DIR,  # exe 输出目录
        "--workpath", WORK_DIR,  # 中间产物目录
        "--specpath", WORK_DIR,  # spec 目录
        "--noconfirm",  # 覆盖旧产物不询问
        SRC,  # 入口脚本
    ]
    print("[打包] %s" % " ".join(cmd[:6]) + " ...")
    ret = subprocess.call(cmd)  # 同步执行
    if ret != 0 or not os.path.exists(DIST_EXE):  # 失败判定
        print("[错误] PyInstaller 打包失败（返回码 %s）" % ret)
        sys.exit(1)  # 终止
    print("[打包] 已完成：%s (%.1f MB)" % (DIST_EXE, os.path.getsize(DIST_EXE) / 1048576.0))


def verify_exe_version(version):
    """回读 exe 版本资源并与源码版本号比对，不一致即终止。

    为什么必须回读：写进去 ≠ 写对了。版本资源一旦缺失或写错，服务端只会安静地
    认为"没有升级包"，面板显示"未部署"，现场无从下手。构建期多花 0.1 秒读一次，
    就能把这类"到现场才发现"的缺陷挡在发版之前 —— 与项目其余"创建后回读校验"
    的纪律一致（如开机自启计划任务的回读、交付 config.ini 的开关比对）。
    """
    want = parse_version(version)  # 期望的四段版本号
    got = read_exe_version(DIST_EXE)  # 实际写入的版本号
    if got is None:  # 完全读不到 → 版本资源没写进去
        print("[错误] exe 内未找到版本资源：服务端将无法识别升级包（面板会显示「升级包：未部署」）")
        sys.exit(1)
    if got != want:  # 读到了但与源码版本不一致
        print("[错误] exe 版本资源与源码不一致：源码 %s，exe %s"
              % ("%d.%d.%d.%d" % want, "%d.%d.%d.%d" % got))
        sys.exit(1)
    print("[校验] exe 版本资源回读 OK：%d.%d.%d.%d（与源码 CLIENT_VERSION 一致）" % got)


def _sha256(path):
    """返回文件 SHA256（用于复制/压缩后的回读校验）。"""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_client_exe():
    """给客户端 exe 做数字签名（仅当存在 01_系统源码/sign_config.json 时）。

    为什么客户端也必须签：实测在装有 360 压缩的机器上，**未签名**的 PyInstaller
    exe 在解压/复制后会被安全组件改写（文件头被清零、长度变化），双击即报
    “文件或目录损坏且无法读取”。服务端 exe 一直有签名所以从未出现该问题。
    签名失败不阻断构建（开发机可能没有证书/时间戳服务不可达），但会打印警告。
    """
    cfg_path = os.path.join(CODE_DIR, "sign_config.json")
    if not os.path.isfile(cfg_path):
        print("[签名] 未配置 sign_config.json，跳过客户端签名")
        return
    code_dir = os.path.dirname(cfg_path)
    if code_dir not in sys.path:
        sys.path.insert(0, code_dir)  # 复用服务端构建脚本里的签名实现（单一来源）
    try:
        import build_release as br
        cfg = br.load_sign_config()
        signtool = br.find_signtool() if cfg else None
        if not cfg or not signtool:
            print("[签名] 未找到证书或 signtool，跳过客户端签名")
            return
        if br.sign_exe(DIST_EXE, cfg, signtool):
            print("[签名] 客户端 exe 已签名（避免安全软件把未签名 exe 误判改写）")
        else:
            print("[签名] 警告：客户端签名失败，产物仍会生成")
    except Exception as e:  # 签名只是加分项，不能因此让打包失败
        print("[签名] 警告：客户端签名异常：%s" % e)


def deploy_upgrade_pkg():
    """把刚打好的 exe 复制到 客户端文件/升级包/，作为交付包内可下发的升级包。

    为什么要放这一份：服务端把"程序目录下的 升级包/NTPClient.exe"当作可下发的
    升级包来源。首次交付时放入当前版本，作用有三：
      ① 让现场管理员看到一个**位置正确的样板**，下次升版本只需替换这个文件；
      ② 使面板「客户端管理」页立刻能读出升级包版本，一眼确认 OTA 链路是通的；
      ③ 走通一次真实的"下发—下载—校验"流程，便于现场验收时演示。
    注意：客户端安装包（zip）里的版本与此相同，因此本版本下发后不会有客户端需要升级，
    这是预期行为（同版本不升级）。
    """
    os.makedirs(UPGRADE_DIR, exist_ok=True)  # 目录不存在则创建
    dst = os.path.join(UPGRADE_DIR, "NTPClient.exe")  # 服务端按此固定文件名查找
    shutil.copy2(DIST_EXE, dst)  # 保留时间戳，便于识别是哪次构建产出的
    # 回读校验：确认复制后的字节与源文件完全一致。现场出现过"复制后被安全软件
    # 改写导致 exe 损坏"的案例，构建期多读一次就能把问题挡在交付之前。
    if _sha256(DIST_EXE) != _sha256(dst):
        print("[错误] 升级包复制后校验失败（文件被改写）：%s" % dst)
        sys.exit(1)
    print("[升级包] 已投放：%s (%.1f MB)" % (dst, os.path.getsize(dst) / 1048576.0))


def build_zip():
    """组装下载包：exe + GBK 编码的 System.ini 模板 + 使用说明。"""
    if os.path.isdir(STAGE_DIR):  # 清理上次暂存
        shutil.rmtree(STAGE_DIR)
    os.makedirs(STAGE_DIR)  # 新建暂存目录

    shutil.copy2(DIST_EXE, os.path.join(STAGE_DIR, "NTPClient.exe"))  # 客户端本体
    # 为什么用 GBK：现场 Windows 记事本默认按 ANSI 打开，GBK 可避免中文注释乱码
    with open(os.path.join(STAGE_DIR, "System.ini"), "w", encoding="gbk") as f:
        f.write(INI_TEMPLATE)  # 配置模板
    with open(os.path.join(STAGE_DIR, "使用说明.txt"), "w", encoding="gbk") as f:
        f.write(README_TEMPLATE)  # 使用说明

    with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED) as z:  # 组装压缩包
        for name in ("NTPClient.exe", "System.ini", "使用说明.txt"):  # 固定三件套
            z.write(os.path.join(STAGE_DIR, name), name)  # 写入（不带目录前缀，解压即得）
    # 回读校验：确认压缩包里的 exe 与磁盘上被签名的 exe 字节一致
    # （现场出现过"未签名客户端被安全软件改写"导致解压后无法运行，必须挡住）
    with zipfile.ZipFile(ZIP_PATH) as z:
        if hashlib.sha256(z.read("NTPClient.exe")).hexdigest() != _sha256(DIST_EXE):
            print("[错误] 下载包内 exe 校验失败（与源文件不一致）：%s" % ZIP_PATH)
            sys.exit(1)
    print("[打包] 下载包已生成：%s (%.1f MB)" % (ZIP_PATH, os.path.getsize(ZIP_PATH) / 1048576.0))


def main():
    """入口：校验环境 → 写版本资源 → 打包 → 回读校验 → 部署升级包 → 组装下载包。"""
    ensure_32bit()  # 架构校验
    version_file = write_version_file(client.CLIENT_VERSION)  # 生成版本资源文本
    run_pyinstaller(version_file)  # 生成 exe（带版本资源）
    verify_exe_version(client.CLIENT_VERSION)  # 回读校验版本资源确实写对了
    sign_client_exe()  # 数字签名（有证书才签）：避免安全软件改写未签名 exe
    deploy_upgrade_pkg()  # 投放升级包（供面板 OTA 使用）
    build_zip()  # 生成 zip
    print("[完成] 客户端 v%s 已就绪：面板「客户端下载」可取 zip，「客户端管理」可下发 OTA"
          % client.CLIENT_VERSION)


if __name__ == "__main__":
    main()
