# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】装在员工电脑上的那个"自动对时"小程序
# ======================================================================
# 它和服务器不是一回事：服务器负责报时，这个客户端负责定时去问服务器、
# 并把自己电脑的时间改对。带一个小窗口和系统托盘图标。
# 大致流程：读同目录 System.ini（服务器地址、多久同步一次）→ 到点就问
# 一次服务器 → 判断偏差是否离谱（太离谱宁可不改）→ 在管理员权限下
# 修正本机时间 → 把结果显示在窗口里 → 托盘常驻等待下一次。
# 还负责：开机自启（计划任务）、向中心定期报到、按中心指定的版本升级自己。
# 关键判断：偏差超过设定上限时不改表，防止服务器给错时间把电脑带跑偏；
# 没有管理员权限时不会强行改系统时间。
# ======================================================================
"""NTP 授时客户端（重写版）—— 去除原程序的厂商宣传区，仅保留基本授时功能。

【为什么重写】
原客户端 TimeSync.exe 由 Embarcadero Delphi 编译且未提供源码。分析其内嵌窗体资源
（DFM）后确认，界面中部的蓝色宣传区由两部分组成：
  ① 控件 lbl1~lbl8（8 个 TLabel）—— 宣传文字，可用 System.ini 的 showad=0 隐藏；
  ② 控件 img1（TImage，Align=alClient）—— 一张编译进 exe 的 PNG 背景图，配置无法移除。
因此改用 Python + tkinter 按原界面样式与功能重写：宣传区彻底消失，
同时沿用原程序的 System.ini 键名，现场可直接沿用既有配置文件。

【功能对等】
1. 按配置的服务器地址与间隔自动查询 NTP 时间，并支持"手动"立即同步；
2. 以查询结果校正本机时钟（需以管理员身份运行，与 Windows 授时机制一致）；
3. 配置保存在程序目录下的 System.ini（GBK 编码，兼容原程序键名）；
4. 可最小化到系统托盘，托盘右键菜单可显示主界面或退出；
5. 支持"开机自动启动"：以 **Windows 计划任务**方式实现（登录时触发、以最高权限
   运行），开机后自动静默驻留托盘、无需人工干预。之所以不用启动文件夹/注册表 Run 键，
   是因为本程序需管理员权限，那两种方式登录时会弹 UAC 确认框，现场无人值守终端无法接受。
6. 支持"受中心集中管理"：首次由人工在 System.ini 的 [Center] 段填好中心地址与密钥后，
   此后即可由中心统一下发配置参数、远程升级版本，无需再跑现场。

【集中管理是怎么工作的】
  客户端按心跳间隔向中心 POST 一次状态（机器码 / 主机名 / 版本 / 上次偏差 / 自启开关），
  中心在响应里捎带两类指令：
    · config  —— 配置参数（服务器地址 / 同步间隔 / 时间偏移 / 心跳间隔），
                 客户端合并写入 System.ini 并立即生效；
    · upgrade —— 新版安装包信息（版本 / 大小 / SHA256），客户端下载校验后替换自身并重启。
  升级采用"下载到临时名 → 外部批处理替换 → 拉起新版本"的流程：Windows 不允许覆盖正在
  运行的 exe，必须由外部进程在旧进程退出后完成替换。若新版本启动即崩，批处理会自动把旧
  版本换回去（回滚），避免终端彻底失联。
  **升级不改变 exe 的路径与文件名**，因此"开机自动启动"的计划任务无需重建、天然继续有效。

【运行参数】--silent  静默启动（不弹主窗口，直接驻留托盘）；由自启动计划任务传入。

【界面样式】仿原版深色风格：顶部白底蓝框时间显示，中部同步状态区，
底部为 NTP Server 地址 / 同步间隔（秒）/ 配置 / 手动，末行为「开机自动启动」开关。

【依赖】pywin32（用于校正系统时间与系统托盘）。打包时由 PyInstaller 一并收录。
与中心通信只用标准库 urllib，不引入第三方 HTTP 依赖，保持单文件体积可控。
"""
import atexit  # 注册"程序退出时恢复时钟速率"的保险（微调残留会让时钟一直偏快/偏慢）
import collections  # 保序容器：写回 System.ini 时保留未知键及其原始顺序
import ctypes  # 调用 Windows 底层的"时钟微调"接口（pywin32 没有封装这两个函数）
import ctypes.wintypes  # 必须显式导入：只 import ctypes 不会加载它（服务端曾因此静默失败）
import datetime  # 时间换算与格式化
import hashlib  # 计算机器码指纹、校验升级包 SHA256
import json  # 与中心通信的报文编解码
import logging  # 运行日志（现场排查同步/升级问题的唯一手段）
import logging.handlers  # 日志按大小轮转，避免长期运行把磁盘写满
import os  # 路径处理
import platform  # 取主机名与系统版本，用于上报给中心
import queue  # 工作线程 → UI 线程的动作队列（tkinter 控件只能由主线程碰）
import re  # 解析 schtasks 回读的 XML（校验计划任务是否真的指向本程序）
import socket  # UDP 收发 NTP 报文
import struct  # NTP 报文的二进制打包/解包
import subprocess  # 调用 schtasks.exe 管理计划任务、调用批处理完成自升级
import sys  # 判断打包运行态
import tempfile  # 生成计划任务 XML 与升级辅助批处理的临时文件
import threading  # 托盘消息循环、同步线程与心跳线程
import time  # 计时与倒计时
import tkinter as tk  # 标准库 GUI 工具包（无需第三方依赖，打包体积小）
import urllib.error  # 区分"中心返回业务错误"与"网络不可达"（两者提示完全不同）
import urllib.request  # HTTP 心跳与升级包下载（标准库实现，不引入第三方依赖）
import uuid  # 取网卡地址，参与机器码指纹计算
from tkinter import messagebox  # 提示/告警对话框

# ============ 常量定义 ============
APP_TITLE = "NTP授时客户端"  # 默认窗口标题（可被 System.ini 的 caption 覆盖）
INI_NAME = "System.ini"  # 配置文件名：与原程序保持一致，便于现场沿用
NTP_PORT = 123  # NTP 标准端口
NTP_DELTA = 2208988800  # NTP 纪元(1900-01-01) 与 Unix 纪元(1970-01-01) 的秒差
DEFAULT_SERVER = "ntp.aliyun.com"  # 默认授时服务器（现场可改为本机 NTP 服务器）
DEFAULT_INTERVAL = 30  # 默认同步间隔（秒）
MIN_INTERVAL = 5  # 最小同步间隔，防止过于频繁地冲击服务器

# ============ 版本与集中管理常量 ============
CLIENT_VERSION = "2.0.1"  # 客户端版本号（上报给中心用于比对是否需要升级；打包脚本据此写 exe 版本资源）
# 为什么这一次要动版本号（v2.0.1）：新增「平滑微调（slew）」——小偏差慢慢调、不再每次硬跳。
# 版本号是 OTA 的唯一依据 —— 不动它，已安装 2.0.0 的终端不会触发升级，
# 新能力永远到不了现网（老客户端校时仍会每次跳变）。
CENTER_DEFAULT_PORT = 18080  # 中心 HTTP 端口默认值（与服务器 http_port 默认值一致）
CENTER_DEFAULT_HEARTBEAT = 60  # 默认心跳间隔（秒）
CENTER_TIMEOUT = 10  # 心跳等短请求的超时（秒）；升级包下载另设更长超时，见 download_upgrade()
CENTER_DEFAULT_KEY = ""  # 预共享密钥默认值：出厂为空（中心首次运行随机生成，面板下载时自动写入）
# 内置 NTP 服务端 / Modbus TCP 服务端的默认端口（均默认关闭，需显式开启）
NTP_SERVER_DEFAULT_PORT = 123
MODBUS_DEFAULT_PORT = 5020
# 单次同步可接受的最大偏差（秒）。超过即拒绝写入系统时钟。
# 【大白话】这就是客户端的“防跳变保险丝”：
#   万一连到了一台坏掉的、或被坏人伪造的授时服务器，它报的时间可能离谱到“差好几年”。
#   如果二话不说就照着改本机时钟，这台工控电脑的时间会瞬间跳到几年后/前，
#   数据库、日志、证书、定时任务全乱套，现场还很难第一时间发现。
#   所以我们设一道红线：偏差超过 24 小时（86400 秒）就判定“这时间不可信”，直接拒绝改时间。
#   24 小时既能拦住“荒谬值”，又不会误伤真正需要的大幅校正（比如主板电池没电导致时间归零）。
MAX_ACCEPT_OFFSET = 86400.0

# ---- 平滑微调（slew）相关常量：让时间“慢慢走对”，而不是“一下子跳过去” ----
# 为什么要这套东西：很多程序（数据库、日志、证书、定时任务）都假设“时间只会连续往前走”。
# 直接把时钟拨到正确时间（step）会让时间瞬间跳跃，这些程序就可能错乱。
# 所以：小偏差不跳，让时钟走得稍快/稍慢一点、慢慢追上；只有大偏差才偶尔跳一次。
CLOCK_STEP_THRESHOLD = 0.5    # 偏差超过 0.5 秒才“跳”一次；小于它一律慢慢调（秒）
CLOCK_SLEW_MIN_OFFSET = 0.005  # 偏差小于 5 毫秒视为已对准，停止微调、恢复正常走时（秒）
CLOCK_SLEW_MAX_PPM = 200      # 微调最快速度：每秒最多把时钟调快/调慢 200/1000000 = 0.02%
SLEW_CFG_KEYS = ("slewEnabled", "slewStepThreshold", "slewMaxPpm")  # 暴露到 ini 的三个开关
MUTEX_NAME = "Global\\NTPClientSingleInstance"  # 单实例互斥体名（Global 前缀使其跨会话生效）
_INSTANCE_MUTEX = None  # 互斥体句柄的全局引用：必须一直持有，否则句柄被回收即等于释放了锁


def offset_is_sane(offset: float) -> bool:
    """判断一次同步得到的偏差是否在可接受范围内。

    单独抽成纯函数的原因：这是本项目**安全底线**上的一行判断，必须能被单元测试直接覆盖，
    不能埋在带线程与界面的 _sync_worker 里"只能靠肉眼看"。判据见 MAX_ACCEPT_OFFSET 的说明。
    """
    try:
        return abs(float(offset)) <= MAX_ACCEPT_OFFSET
    except (TypeError, ValueError):
        return False  # 偏差算不出数值（NaN/None）：一律按不可信处理，宁可不同步

# ============ 开机自动启动（以计划任务实现） ============
# 【为什么不用"启动文件夹快捷方式"或"注册表 Run 键"】
# 本程序的清单声明了 requireAdministrator（校时必须要管理员权限）。上述两种方式在
# 用户登录时**会弹出 UAC 确认框**；若用户点"否"，程序根本起不来，或退化为普通权限
# 运行导致校时失败 —— 现场无人值守终端无法接受。
# 计划任务配合 /RL HIGHEST（最高权限运行）可以安静地以管理员权限启动，全程不弹框，
# 这与本服务器端 install_service.exe 的方案 A 思路一致，且不引入任何新依赖。
AUTOSTART_TASK = "NTPClientAutoStart"  # 计划任务名（改名会让已部署机器的自启动失效）
AUTOSTART_ARG = "--silent"  # 自启动时附加的参数：静默启动（不弹主窗口，直接驻留托盘）
AUTOSTART_DELAY_SEC = 20  # 登录后延迟多少秒再拉起（等网络栈就绪，提高首次同步成功率）
AUTOSTART_DELAY_ISO = "PT%dS" % AUTOSTART_DELAY_SEC  # XML 里用的 ISO 8601 时长写法（如 PT20S）

# ============ 配色（深色版；与 Web 面板共用同一套语义令牌，仅覆盖深色层） ============
# 依据《界面设计规范》§5.3/§5.4：
#   · 客户端保留深色（常驻托盘的小挂件，深底亮字在"只看一眼"场景下识别更快，
#     且叠在桌面/工控软件上不像一块刺眼的白贴片）；面板是数据密集表格界面，浅色更耐读。
#     —— 深浅不同是分工，不是不一致。
#   · 但**语义令牌必须与面板同源**：成功/告警/危险在两端是同一个含义、同一个色相。
#     下方取值即令牌深色层的落地（括号内为该值在深色底上的实测对比度）。
# tkinter 用不了 CSS 变量，故只能落成常量；改色请同时对照 设计规范/设计令牌.css。
COL_BG = "#14161a"          # 窗体底 = --color-surface-base 深色层
COL_PANEL = "#1b1e24"       # 卡片/面板 = --color-surface-card 深色层
COL_SUNKEN = "#101215"      # 凹陷区（指标格）= --color-surface-sunken 深色层
COL_HOVER = "#242830"       # 悬停 = --color-surface-hover 深色层
COL_LINE = "#2a2f38"        # 分隔线/边框 = --color-border 深色层
COL_TEXT = "#eef1f6"        # 主文字（14.75:1）
COL_TEXT2 = "#c2c8d2"       # 次要文字（9.93:1）
COL_MUTED = "#9aa2ae"       # 弱化文字（6.48:1；原 #8b95a5 只有 5.52:1，现场强光下偏吃力）
COL_TIME_BG = "#1b1e24"     # 主时钟底色：与卡片同色（原为白底，在近黑窗体上像从别的程序贴过来的）
COL_TIME_FG = "#6f9bff"     # 主时钟文字 = --color-link 深色层（6.21:1）
COL_TIME_BORDER = "#2f6df6"  # 主时钟描边 = --color-primary（与面板品牌蓝一致）
COL_INPUT_BG = "#1b1e24"    # 输入框背景：与卡片同色（原为白色，深色窗体上观感突兀）
COL_INPUT_FG = "#eef1f6"    # 输入框文字
COL_BTN = "#2f6df6"         # 主按钮（保存配置）= --color-primary
COL_BTN_HOVER = "#2558cc"   # 主按钮悬停/按下
COL_BTN2 = "#2a2f38"        # 次要按钮（立即同步）底色：描边式
COL_BTN2_FG = "#6f9bff"     # 次要按钮文字
COL_BTN2_HOVER = "#343b46"  # 次要按钮悬停/按下
COL_OK = "#4fc47f"          # 状态：成功（7.58:1）
COL_WARN = "#e8b34a"        # 状态：告警（8.73:1）
COL_ERR = "#f0736b"         # 状态：失败（5.86:1）
COL_LINK = "#6f9bff"        # 强调/链接文字（6.21:1）
# 【为什么把"手动同步"按钮从绿色改成描边式】
# 绿色在本系统里表示"状态正常/成功"。把主操作按钮做成绿色，用户会把"这个按钮"
# 误读成"这个状态"。绿色必须完整地留给状态，操作按钮只分主次两级。


def app_dir() -> str:
    """返回程序所在目录。

    打包成单文件 exe 后 __file__ 指向临时解包目录，不能用于读写配置；
    因此优先取 sys.executable 所在目录（即 exe 实际所在位置）。
    """
    if getattr(sys, "frozen", False):  # PyInstaller 打包运行态
        return os.path.dirname(os.path.abspath(sys.executable))  # exe 所在目录
    return os.path.dirname(os.path.abspath(__file__))  # 源码运行态：脚本所在目录


INI_PATH = os.path.join(app_dir(), INI_NAME)  # 配置文件绝对路径


# ============ 配置读写（System.ini，GBK 编码） ============
class Config:
    """程序配置：读写 System.ini。

    为什么用 GBK：原程序的 ini 为 ANSI(GBK) 编码且含中文注释，保持一致可使
    新旧程序互相兼容，现场不必重新配置。为什么不用 configparser：需保留原文件的
    自定义注释与键序，且要支持"本程序不认识的键"原样写回，轻量手工解析更可控。
    """

    DEFAULTS = {  # 默认配置（首次运行或配置文件缺失时使用）
        "ntpserver": DEFAULT_SERVER,  # 授时服务器地址
        "synctime": str(DEFAULT_INTERVAL),  # 同步间隔（秒）
        "timeOffset": "0",  # 同步时附加的偏移秒数（正/负）
        "caption": APP_TITLE,  # 窗口标题
        "center_address": "",  # 中心服务器地址（留空=不启用集中管理，仅本机自行授时）
        "center_port": str(CENTER_DEFAULT_PORT),  # 中心 HTTP 端口
        "center_key": CENTER_DEFAULT_KEY,  # 预共享密钥（须与中心 config.ini 的 client_mgmt_psk 一致）
        "center_enable": "1",  # 是否启用与中心通信（1/0）
        "center_heartbeat": str(CENTER_DEFAULT_HEARTBEAT),  # 心跳间隔（秒）
        # ---- 身份（v2.0.0）：注册时默认带计算机名，custom_name 为可选自定义名称 ----
        "custom_name": "",  # 用户自定义注册名称（留空=使用计算机名）
        "center_name": "",  # 中心下发的显示名称（优先级最高）
        # ---- 内置 NTP 服务端（v2.0.0，默认关闭）----
        "ntpserver_enabled": "0",
        "ntpserver_port": str(NTP_SERVER_DEFAULT_PORT),
        # ---- 内置 Modbus TCP 服务端（v2.0.0，默认关闭；寄存器与中心一致）----
        "modbus_enabled": "0",
        "modbus_port": str(MODBUS_DEFAULT_PORT),
        "modbus_unit_id": "1",
        "modbus_base_addr": "0",
        # ---- 平滑微调（v2.0.1）：默认开启，小偏差慢慢调不跳变 ----
        "slewEnabled": "1",           # 1=启用平滑微调（小偏差不跳变），0=关闭（退回旧版“逢同步就跳”）
        "slewStepThreshold": "0.5",   # 偏差超过多少秒才步进一次（秒）
        "slewMaxPpm": "200",          # 微调最大速度（ppm），越大追得越快但对应用影响越大
    }

    TIME_KEYS = ("ntpserver", "synctime", "timeOffset", "caption",
                 "slewEnabled", "slewStepThreshold", "slewMaxPpm")  # [Time] 段由本程序管理的键
    CENTER_KEYS = ("address", "port", "key", "enable", "heartbeat")  # [Center] 段由本程序管理的键
    # [Center] 段的 ini 键名 → 内部键名（加 center_ 前缀，避免与 [Time] 段键名混淆）
    CENTER_MAP = {"address": "center_address", "port": "center_port", "key": "center_key",
                  "enable": "center_enable", "heartbeat": "center_heartbeat"}
    # 新增分段的 ini 键名 → 内部键名（v2.0.0）。集中写在一张表里，加载/保存共用，
    # 避免"读了却存不回"或"存了却读不到"这类两处不同步的静默问题。
    SECTION_MAP = {
        "identity": {"custom_name": "custom_name", "center_name": "center_name"},
        "ntpserver": {"enabled": "ntpserver_enabled", "port": "ntpserver_port"},
        "modbus": {"enabled": "modbus_enabled", "port": "modbus_port",
                   "unit_id": "modbus_unit_id", "base_addr": "modbus_base_addr"},
    }
    # 本程序自动生成的注释文本。为什么要单独列出来：保存时会先把文件里已有的注释
    # 原样收回来再写出去，若程序不认识"哪几条是自己写的"，每保存一次就会把它们重复
    # 追加一遍，文件随保存次数不断膨胀（集中管理下中心每下发一次配置就保存一次）。
    OWN_COMMENTS = (
        ";授时服务器地址（可填域名或 IP，多台用逗号分隔=冗余，如 192.168.1.10,192.168.1.11）",
        ";同步间隔（秒）",
        ";同步时增加或减少的秒数（0=不增减，负数为减少）",
        ";程序标题",
        ";中心服务器地址（留空=不启用集中管理，仅本机自行授时）",
        ";中心 HTTP 端口",
        ";预共享密钥（须与中心 config.ini 的 client_mgmt_psk 一致）",
        ";是否启用与中心通信（1=启用，0=关闭）",
        ";心跳间隔（秒）",
        ";自定义注册名称（留空=使用计算机名；中心下发的名称优先于本项）",
        ";中心下发的显示名称（由中心写入，现场一般不需要手工修改）",
        ";是否启用内置 NTP 服务端（1=启用，0=关闭）",
        ";内置 NTP 服务端端口",
        ";是否启用内置 Modbus TCP 服务端（1=启用，0=关闭）",
        ";内置 Modbus TCP 端口",
        ";Modbus 从站地址（单元号）",
        ";Modbus 保持寄存器起始地址",
        ";是否启用平滑微调（1=小偏差慢慢调不跳变，0=关闭退回直接跳）",
        ";步进阈值（秒）：偏差超过此值才允许跳一次，小于它一律慢慢调",
        ";微调最大速度（ppm）：越大追得越快；200 表示每秒最多调 0.02%",
    )

    def __init__(self):
        """初始化并立即从磁盘载入配置。"""
        self.data = dict(self.DEFAULTS)  # 先填默认值，再被文件内容覆盖
        self.load()  # 载入磁盘配置

    def load(self):
        """从 System.ini 读取键值；文件不存在时保持默认值。

        按 [段] 解析：[Center] 段的键加 center_ 前缀存入，其余段保持原键名 ——
        既兼容原程序的扁平结构，又能安全承载新增的分段配置。
        """
        if not os.path.exists(INI_PATH):  # 首次运行：没有配置文件
            return  # 直接用默认值
        section = ""  # 当前所在段
        try:
            with open(INI_PATH, "r", encoding="gbk", errors="replace") as f:  # GBK 兼容读取
                for raw in f:  # 逐行解析
                    line = raw.strip()  # 去掉首尾空白
                    if not line or line.startswith(";"):  # 跳过空行与注释
                        continue  # 继续下一行
                    if line.startswith("[") and line.endswith("]"):  # 段头行
                        section = line[1:-1].strip().lower()  # 记录当前段（统一小写便于比较）
                        continue  # 继续下一行
                    if "=" not in line:  # 不是 key=value 形式
                        continue  # 忽略
                    key, _, val = line.partition("=")  # 按第一个等号切分
                    key, val = key.strip(), val.strip()  # 去首尾空白
                    if section == "center":  # 中心配置段：加前缀，避免与授时段键名冲突
                        key = self.CENTER_MAP.get(key, "center_" + key)
                    elif section in self.SECTION_MAP:  # v2.0.0 新增分段：按键名映射到内部键
                        key = self.SECTION_MAP[section].get(key, key)
                    self.data[key] = val  # 记录键值
        except OSError:
            pass  # 读取失败时静默使用默认值，避免启动即报错

    def center_ready(self):
        """集中管理是否可用：已启用 + 已填中心地址 + 已填密钥，三者缺一不可。"""
        flag = str(self.data.get("center_enable", "1")).strip().lower()
        if flag not in ("1", "true", "yes", "on"):  # 显式关闭
            return False
        return bool(str(self.data.get("center_address", "")).strip()) and \
            bool(str(self.data.get("center_key", "")).strip())

    def get(self, key, default=""):
        """读取配置项（字符串）。"""
        return self.data.get(key, default)

    def get_int(self, key, default=0, low=None, high=None):
        """读取整数配置项并做范围夹取（非法值回退默认，避免使用处抛异常）。"""
        try:
            val = int(float(self.data.get(key, default)))  # 允许 "30" / "30.0"
        except (TypeError, ValueError):  # 非法内容
            val = default  # 回退默认
        if low is not None and val < low:  # 下限保护
            val = low
        if high is not None and val > high:  # 上限保护
            val = high
        return val

    def get_float(self, key, default=0.0, low=None, high=None):
        """读取浮点配置项并做范围夹取（步进阈值 0.5、微调速度 200 这类小数用）。"""
        try:
            val = float(self.data.get(key, default))
        except (TypeError, ValueError):  # 非法内容
            val = default  # 回退默认
        if low is not None and val < low:
            val = low
        if high is not None and val > high:
            val = high
        return val

    def effective_name(self) -> str:
        """本机对外显示名称：中心命名 > 自定义名称 > 计算机名（三者依次降级）。

        与中心侧同一优先级，保证面板与客户端界面看到的是同一个名字。
        """
        for key in ("center_name", "custom_name"):
            val = str(self.data.get(key, "") or "").strip()
            if val:
                return val
        return platform.node() or machine_code()

    def _read_unknown(self):
        """扫描现有 ini，收集「本程序不管理」的键（按段保序），供保存时原样写回。

        为什么必须保留：原程序的 System.ini 里还有 showad（宣传开关）、showsynclog、
        saveSyncLog 等本程序不使用的键。早期实现直接重写整个文件，一保存就把这些键
        静默抹掉 —— 若现场正处于新旧程序共用一份配置的过渡期，等于破坏了旧程序的配置。
        """
        extra = collections.OrderedDict()  # 段名 → [(键, 值), ...]，保序
        if not os.path.exists(INI_PATH):
            return extra
        section = "Time"  # 缺省视作 [Time] 段
        try:
            with open(INI_PATH, "r", encoding="gbk", errors="replace") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith(";"):
                        continue
                    if line.startswith("[") and line.endswith("]"):
                        section = line[1:-1].strip()
                        continue
                    if "=" not in line:
                        continue
                    key, _, val = line.partition("=")
                    key, val = key.strip(), val.strip()
                    low = section.lower()
                    if low == "time" and key in self.TIME_KEYS:
                        continue  # 本程序管理的键，跳过
                    if low == "center" and key in self.CENTER_KEYS:
                        continue  # 本程序管理的键，跳过
                    if low in self.SECTION_MAP and key in self.SECTION_MAP[low]:
                        continue  # v2.0.0 新增分段的受管键，跳过
                    extra.setdefault(section, []).append((key, val))
        except OSError:
            pass
        return extra

    def _read_comments(self):
        """扫描现有 ini，按段收集「非本程序生成」的注释行，供保存时原样写回。

        为什么必须保留：System.ini 也是现场运维自己记东西的地方（如"这台机器给 3 号线用"）。
        集中管理下，中心每下发一次配置就会触发一次保存；若保存时把这些注释抹掉，
        现场运维的记录会莫名其妙地消失，而且不会有任何提示。
        本程序自己生成的那几条注释（OWN_COMMENTS）要跳过，否则每保存一次就重复追加一遍。
        局限说明：保留的注释会集中排在本段末尾，而不是原先穿插在各键之间的位置 ——
        内容不丢，只损失一点排版上的原始顺序。
        """
        keep = collections.OrderedDict()  # 段名(小写) → [注释行]
        if not os.path.exists(INI_PATH):
            return keep
        section = "Time"  # 缺省视作 [Time] 段
        try:
            with open(INI_PATH, "r", encoding="gbk", errors="replace") as f:
                for raw in f:
                    line = raw.rstrip("\r\n").strip()
                    if not line:  # 空行不保留（保存时会重新排版）
                        continue
                    if line.startswith("[") and line.endswith("]"):  # 段头
                        section = line[1:-1].strip()
                        continue
                    if not line.startswith(";"):  # 只关心注释行
                        continue
                    if line in self.OWN_COMMENTS:  # 自己写的：不重复保留
                        continue
                    keep.setdefault(section.lower(), []).append(line)
        except OSError:
            pass
        return keep

    def save(self):
        """把当前配置写回 System.ini（GBK 编码；保留文件中的未知键与运维自己写的注释）。"""
        extra = self._read_unknown()  # 先取回本程序不管理的键，稍后原样写回
        cmts = self._read_comments()  # 再取回本程序之外的注释行，同样原样写回
        lines = [  # 输出内容（顺序与注释尽量与原文件一致）
            "[Time]",
            ";授时服务器地址（可填域名或 IP，多台用逗号分隔=冗余，如 192.168.1.10,192.168.1.11）",
            "ntpserver=%s" % self.data.get("ntpserver", DEFAULT_SERVER),
            ";同步间隔（秒）",
            "synctime=%s" % self.data.get("synctime", str(DEFAULT_INTERVAL)),
            ";同步时增加或减少的秒数（0=不增减，负数为减少）",
            "timeOffset=%s" % self.data.get("timeOffset", "0"),
            ";程序标题",
            "caption=%s" % self.data.get("caption", APP_TITLE),
            ";是否启用平滑微调（1=小偏差慢慢调不跳变，0=关闭退回直接跳）",
            "slewEnabled=%s" % self.data.get("slewEnabled", "1"),
            ";步进阈值（秒）：偏差超过此值才允许跳一次，小于它一律慢慢调",
            "slewStepThreshold=%s" % self.data.get("slewStepThreshold", "0.5"),
            ";微调最大速度（ppm）：越大追得越快；200 表示每秒最多调 0.02%",
            "slewMaxPpm=%s" % self.data.get("slewMaxPpm", "200"),
        ]
        for k, v in extra.get("Time", []) + extra.get("time", []):  # 归位 [Time] 段中的未知键
            lines.append("%s=%s" % (k, v))
        lines += cmts.get("time", [])  # 归位 [Time] 段中运维自己写的注释
        lines += [
            "",
            "[Center]",
            ";中心服务器地址（留空=不启用集中管理，仅本机自行授时）",
            "address=%s" % self.data.get("center_address", ""),
            ";中心 HTTP 端口",
            "port=%s" % self.data.get("center_port", str(CENTER_DEFAULT_PORT)),
            ";预共享密钥（须与中心 config.ini 的 client_mgmt_psk 一致）",
            "key=%s" % self.data.get("center_key", ""),
            ";是否启用与中心通信（1=启用，0=关闭）",
            "enable=%s" % self.data.get("center_enable", "1"),
            ";心跳间隔（秒）",
            "heartbeat=%s" % self.data.get("center_heartbeat", str(CENTER_DEFAULT_HEARTBEAT)),
        ]
        for k, v in extra.get("Center", []) + extra.get("center", []):  # 归位 [Center] 段中的未知键
            lines.append("%s=%s" % (k, v))
        lines += cmts.get("center", [])  # 归位 [Center] 段中运维自己写的注释
        # ---- v2.0.0 新增分段：身份 / 内置服务端 ----
        lines += [
            "",
            "[Identity]",
            ";自定义注册名称（留空=使用计算机名；中心下发的名称优先于本项）",
            "custom_name=%s" % self.data.get("custom_name", ""),
            ";中心下发的显示名称（由中心写入，现场一般不需要手工修改）",
            "center_name=%s" % self.data.get("center_name", ""),
        ]
        for k, v in extra.get("Identity", []) + extra.get("identity", []):
            lines.append("%s=%s" % (k, v))
        lines += cmts.get("identity", [])
        lines += [
            "",
            "[NTPServer]",
            ";是否启用内置 NTP 服务端（1=启用，0=关闭）",
            "enabled=%s" % self.data.get("ntpserver_enabled", "0"),
            ";内置 NTP 服务端端口",
            "port=%s" % self.data.get("ntpserver_port", str(NTP_SERVER_DEFAULT_PORT)),
        ]
        for k, v in extra.get("NTPServer", []) + extra.get("ntpserver", []):
            lines.append("%s=%s" % (k, v))
        lines += cmts.get("ntpserver", [])
        lines += [
            "",
            "[Modbus]",
            ";是否启用内置 Modbus TCP 服务端（1=启用，0=关闭）",
            "enabled=%s" % self.data.get("modbus_enabled", "0"),
            ";内置 Modbus TCP 端口",
            "port=%s" % self.data.get("modbus_port", str(MODBUS_DEFAULT_PORT)),
            ";Modbus 从站地址（单元号）",
            "unit_id=%s" % self.data.get("modbus_unit_id", "1"),
            ";Modbus 保持寄存器起始地址",
            "base_addr=%s" % self.data.get("modbus_base_addr", "0"),
        ]
        for k, v in extra.get("Modbus", []) + extra.get("modbus", []):
            lines.append("%s=%s" % (k, v))
        lines += cmts.get("modbus", [])
        for sec, items in extra.items():  # 其余分段整体保留在文件末尾
            if sec.lower() in ("time", "center", "identity", "ntpserver", "modbus"):
                continue  # 已在上面处理
            lines.append("")
            lines.append("[%s]" % sec)
            for k, v in items:
                lines.append("%s=%s" % (k, v))
            lines += cmts.get(sec.lower(), [])  # 该段中运维自己写的注释
        # 未知段之外的注释（如文件开头的说明）挂在最后，避免丢失
        for sec, items in cmts.items():
            if sec in ("time", "center", "identity", "ntpserver", "modbus") or any(s.lower() == sec for s in extra):
                continue
            lines += items
        try:
            with open(INI_PATH, "w", encoding="gbk", errors="replace") as f:  # GBK 写出
                f.write("\r\n".join(lines) + "\r\n")  # Windows 换行
            return True  # 保存成功
        except OSError:
            return False  # 保存失败（如目录只读）


# ============ SNTP 查询 ============
# 每台服务器最近一次应答里的"时间质量"，供 query_ntp_best 选源时参考。
# 只是缓存，不改 query_ntp 的返回值（老调用方与单测都保持原样）。
_last_reply_quality = {}
_LAST_SELECTED_SOURCE = {"host": None}


def query_ntp(host: str, timeout: float = 3.0):
    """向 host 查询 NTP 时间。

    返回 (本机偏差秒数, 往返延迟秒数, 服务器发送时刻的 Unix 时间戳)；
    失败时抛出异常。算法采用 NTP 标准四时戳法：
        offset = ((T2 - T1) + (T3 - T4)) / 2
        delay  = (T4 - T1) - (T3 - T2)
    其中 T1=本机发送、T2=服务器接收、T3=服务器发送、T4=本机接收。
    """
    pkt = bytearray(48)  # NTP 报文固定 48 字节
    pkt[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3（客户端）
    t1 = time.time()  # 本机发送时刻（Unix UTC 秒）
    pkt[40:48] = struct.pack("!II", int(t1 + NTP_DELTA), int((t1 % 1) * 2 ** 32))  # Transmit Timestamp

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # UDP 套接字
    sock.settimeout(timeout)  # 超时保护，避免界面卡死
    try:
        sock.sendto(bytes(pkt), (host, NTP_PORT))  # 发出请求
        data, _ = sock.recvfrom(512)  # 接收应答
    finally:
        sock.close()  # 无论成功失败都释放套接字

    if len(data) < 48:  # 报文长度不足
        raise ValueError("NTP 应答长度不足（%d 字节）" % len(data))
    if (data[0] & 0x07) not in (4, 5):  # Mode 非服务器/广播
        raise ValueError("NTP 应答 Mode 非法（%d）" % (data[0] & 0x07))
    if data[1] == 0:  # Stratum 0 表示 Kiss-o'-Death，通常为拒绝服务
        raise ValueError("服务器返回 Kiss-o'-Death（可能被限流）")
    _last_reply_quality[host] = {"li": data[0] >> 6, "stratum": data[1]}

    t4 = time.time()  # 本机接收时刻
    t2 = struct.unpack("!II", data[32:40])  # 服务器接收时刻
    t3 = struct.unpack("!II", data[40:48])  # 服务器发送时刻
    t2 = (t2[0] - NTP_DELTA) + t2[1] / 2 ** 32  # 换算为 Unix 秒
    t3 = (t3[0] - NTP_DELTA) + t3[1] / 2 ** 32  # 换算为 Unix 秒
    offset = ((t2 - t1) + (t3 - t4)) / 2.0  # 本机相对服务器的偏差
    delay = (t4 - t1) - (t3 - t2)  # 往返网络延迟（已扣除服务器处理时间）
    return offset, delay, t3  # 返回偏差、延迟、服务器发送时刻


def parse_ntp_servers(raw: str):
    """把服务器地址串解析为去重后的列表，支持逗号 / 空格 / 分号分隔（多中心冗余）。

    为什么要支持多地址：工业现场常部署两台授时服务器互为备份，客户端配两个地址后，
    一台宕机另一台自动顶上，避免单点。这里把分隔符归一，兼容手填时混用逗号与空格。
    """
    return [h.strip() for h in re.split(r"[,;\s]+", raw or "") if h.strip()]


def query_ntp_best(hosts, timeout: float = 3.0):
    """多服务器选源：先看时间质量，再比延迟，并记住上次选中的那台（防抖动）。

    返回 (实际选中的 host, 偏差秒, 往返延迟秒, 服务器发送时刻) —— 与旧版一致。
    变化点：① 服务端在应答里标了 LI=3 / stratum>=16（不可信）时直接不选它；
    ② 层级更低（stratum 更小）的优先；③ 同层级时给上次选中的源一点微小奖励，
    避免两台延迟相近时每轮来回跳。缓存不到质量信息时退化为原来的"只比延迟"。
    """
    candidates, errors = [], []
    for host in hosts:
        try:
            offset, delay, server_ts = query_ntp(host, timeout)
            q = _last_reply_quality.get(host, {})
            li, stratum = int(q.get("li", 0) or 0), int(q.get("stratum", 3) or 3)
            if li == 3 or stratum >= 16:
                errors.append("%s: 服务端标记时间不可信" % host)
                continue
            sticky = -0.0005 if host == _LAST_SELECTED_SOURCE["host"] else 0.0
            candidates.append(((stratum, delay + sticky),
                               (host, offset, delay, server_ts)))
        except Exception as e:
            errors.append("%s: %s" % (host, e))
    if not candidates:
        raise RuntimeError("所有服务器均不可达（%s）" % ("; ".join(errors) if errors else "无可用服务器"))
    candidates.sort(key=lambda x: x[0])
    best = candidates[0][1]
    _LAST_SELECTED_SOURCE["host"] = best[0]
    return best


# ============ 校正本机时钟（需管理员权限） ============
def set_system_time(unix_ts: float) -> bool:
    """把本机时钟设置为指定的 Unix 时间戳（UTC）;返回是否成功。

    为什么用 pywin32：它把"启用以 SE_SYSTEMTIME_NAME 特权 + 调用 SetSystemTime"
    这两步封装得比裸 ctypes 更稳（ctypes 下 LookupPrivilegeValue 的宽字符参数
    极易因未设 argtypes 而被当作 ANSI 处理，导致提权静默失败）。
    为什么必须传入 UTC：SetSystemTime 的参数一律按 UTC 解释，若传本地时间，
    在非 UTC 时区会直接跑偏一个时差（这是极易踩的坑）。
    """
    import win32api  # 延迟导入：便于在缺少 pywin32 时给出清晰提示
    import win32con
    import win32security

    try:  # 启用"修改系统时间"特权
        token = win32security.OpenProcessToken(  # 打开当前进程令牌
            win32api.GetCurrentProcess(),
            win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
        win32security.AdjustTokenPrivileges(  # 启用特权
            token, False,
            [(win32security.LookupPrivilegeValue(None, win32security.SE_SYSTEMTIME_NAME),
              win32con.SE_PRIVILEGE_ENABLED)])
        win32api.CloseHandle(token)  # 释放令牌句柄
    except Exception:
        return False  # 提权失败（多为未以管理员身份运行）

    dt = datetime.datetime.fromtimestamp(unix_ts, datetime.timezone.utc)  # 取 UTC 各字段
    try:
        win32api.SetSystemTime(  # 写入系统时间
            dt.year, dt.month, (dt.weekday() + 1) % 7, dt.day,  # weekday(): 周一=0，Win32 需 周日=0
            dt.hour, dt.minute, dt.second, dt.microsecond // 1000)
        return True  # 成功
    except Exception:
        return False  # 失败（权限或参数问题）


# ======================================================================
# ============ 平滑微调（slew）：让时间“慢慢走对”，不“一下子跳过去” ============
# ======================================================================
# 【给新手的白话说明 · 这一整块是本次新增的核心功能】
# 原来的做法：每次同步算出偏差，就直接把电脑时钟拨到正确时间（step）。
#   问题：这一瞬间时间会“跳”。数据库、日志、证书、定时任务都假设时间连续往前走，
#         跳一下就可能错乱（证书突然过期、定时任务乱触发）。
# 现在的做法（和中心服务器一致）：
#   · 偏差小（≤0.5 秒）→ 不拨表！而是让电脑时钟“走得稍快或稍慢一点”，
#     像调老挂钟的快慢针，慢慢把偏差磨平。这段期间时间始终连续，绝不跳变。
#   · 偏差大（>0.5 秒，比如主板电池没电导致差了几小时）→ 才拨表一次（step），
#     因为偏差太大靠慢慢调要等到猴年马月。
#   · 偏差已经很小（≤5 毫秒）→ 停掉微调，让时钟按正常速度走。
#
# 实现要点（Windows 专属，服务端踩过坑验证过的做法）：
#   · 微调靠 Windows 的 SetSystemTimeAdjustment：改的是“时钟每秒走多少”，不是“当前几点”。
#   · 它需要管理员权限里的 SeSystemtimePrivilege，且这个特权默认“存在但禁用”，
#     必须先显式启用；pywin32 没有封装微调函数，所以用 ctypes 直接调 kernel32。
#   · 微调是“内核级状态”，程序退出/崩溃后不会自动清零！如果残留一个“走得偏快”的速率，
#     电脑时钟会一直快下去。所以程序退出时（atexit）必须调用 slew_stop() 恢复原状。
# ======================================================================

# ---- 微调运行态（模块级全局变量：整个程序共用这一份状态）----
_slew_active = False        # 当前是否正在微调（True=时钟正被调快/调慢）
_slew_warned = False        # 微调不可用是否已警告过（只警告一次，避免刷屏）
_slew_base_units = 0        # 系统原始“每滴答走多少”（100ns 单位），停微调时用它恢复
_slew_base_disabled = True  # 系统原始“是否禁用微调”标志，停微调时用它恢复
_slew_k32 = None            # kernel32 句柄缓存（避免反复加载）
_slew_last_error = ""       # 最近一次微调相关失败原因（写日志用）


def _slew_k32_dll():
    """拿到 kernel32 的句柄。use_last_error=True 才能读到真实的错误码。"""
    global _slew_k32
    if _slew_k32 is None:
        _slew_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return _slew_k32


def _win_get_time_adjustment():
    """读取系统当前的时钟微调参数。返回 (是否禁用, 每滴答周期, 调整量) 或 None（失败）。"""
    global _slew_last_error
    if sys.platform != "win32":
        return None
    try:
        disabled = ctypes.wintypes.BOOL()
        period = ctypes.wintypes.DWORD()
        adj = ctypes.wintypes.DWORD()
        ok = _slew_k32_dll().GetSystemTimeAdjustment(
            ctypes.byref(adj), ctypes.byref(period), ctypes.byref(disabled))
        if not ok:
            _slew_last_error = "GetSystemTimeAdjustment 失败，错误码=%s" % ctypes.get_last_error()
            return None
        return bool(disabled.value), period.value, adj.value
    except Exception as e:
        _slew_last_error = "读取时钟参数异常：%s" % e
        return None


def _win_set_time_adjustment(adj_units: int, disabled: bool) -> bool:
    """设置系统时钟微调参数。需要管理员权限，否则返回 False。"""
    global _slew_last_error
    if sys.platform != "win32":
        return False
    try:
        ok = _slew_k32_dll().SetSystemTimeAdjustment(
            ctypes.wintypes.DWORD(max(0, int(adj_units))),  # 调整量不能为负
            ctypes.wintypes.BOOL(disabled))
        if not ok:
            _slew_last_error = "SetSystemTimeAdjustment 失败，错误码=%s" % ctypes.get_last_error()
        return bool(ok)
    except Exception as e:
        _slew_last_error = "设置时钟参数异常：%s" % e
        return False


def _enable_systemtime_privilege() -> bool:
    """启用“修改系统时间”特权（微调也要它）。复用 set_system_time 里验证过的 pywin32 写法。"""
    try:
        import win32api
        import win32con
        import win32security
        token = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(),
            win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
        win32security.AdjustTokenPrivileges(
            token, False,
            [(win32security.LookupPrivilegeValue(None, win32security.SE_SYSTEMTIME_NAME),
              win32con.SE_PRIVILEGE_ENABLED)])
        win32api.CloseHandle(token)
        return True
    except Exception:
        return False  # 多半是没用管理员身份运行


def compute_slew_adjustment(offset: float, base_units: int, max_ppm: int) -> int:
    """纯函数：根据偏差算出“每个时钟滴答应该走多少”。（纯函数=不碰系统、方便单测）

    算法是“比例控制”：偏差越大，调得越快，但最快不超过 max_ppm。
      · 本机偏慢（offset>0）→ 让时钟走快一点
      · 本机偏快（offset<0）→ 让时钟走慢一点
    """
    ppm = offset * max_ppm  # 1 秒偏差 → 满速
    ppm = max(-max_ppm, min(max_ppm, ppm))  # 夹在 ±max_ppm 之间
    delta = int(round(ppm / 1_000_000.0 * base_units))  # 换算成每个滴答多走/少走的单位
    return base_units + delta


def slew_stop():
    """停止微调，把时钟速率恢复成系统默认值。（程序退出时必须调用！）

    为什么必须：微调改的是内核里的速率，程序关掉后不会自动恢复。
    如果残留“走得偏快”的速率，电脑时钟会一直快下去 —— 后果比不校时还严重。
    本函数可重复调用（没在微调时直接返回），所以各处都敢放心调。
    """
    global _slew_active
    if not _slew_active:
        return
    if _win_set_time_adjustment(_slew_base_units, _slew_base_disabled):
        logging.info("时钟微调已停止，系统时钟速率已恢复正常")
    _slew_active = False


def slew_system_clock(offset: float) -> bool:
    """对一个小偏差启动/更新平滑微调：让时钟慢慢追上，不产生时间跳变。

    :param offset: 偏差秒数（正=本机慢，负=本机快）
    :return: 是否成功设置了微调速率；False 表示不可用（会自动退化，由调用方决定兜底）
    """
    global _slew_active, _slew_warned, _slew_base_units, _slew_base_disabled
    if sys.platform != "win32":
        return False
    if not _slew_active:  # 第一次微调：先记下系统原始参数，停的时候才能恢复
        if not _enable_systemtime_privilege():  # 提权（管理员权限）
            if not _slew_warned:
                logging.warning("无管理员权限，无法启用时钟微调（将以步进方式校正）")
                _slew_warned = True
            return False
        info = _win_get_time_adjustment()
        if info is None:
            if not _slew_warned:
                logging.warning("无法读取系统时钟参数，微调不可用（%s）", _slew_last_error)
                _slew_warned = True
            return False
        _slew_base_disabled, _period, _slew_base_units = info
        if _slew_base_units == 0:  # 极少数系统读到 0，用典型值兜底（15.625ms）
            _slew_base_units = 156250
    target = compute_slew_adjustment(offset, _slew_base_units, CLOCK_SLEW_MAX_PPM)
    if _win_set_time_adjustment(target, False):
        if not _slew_active:
            ppm = (target - _slew_base_units) / _slew_base_units * 1_000_000
            logging.info("时钟微调已启动：偏差 %+.3f 秒，速率 %+.1f ppm（平滑收敛，无跳变）", offset, ppm)
        _slew_active = True
        return True
    if not _slew_warned:
        logging.warning("设置时钟微调失败（%s），将以步进方式校正", _slew_last_error)
        _slew_warned = True
    return False


def choose_clock_action(offset, cfg, step_threshold=None, max_ppm=None):
    """纯函数：根据偏差和配置，决定这一轮“怎么校时”。（不碰系统、方便单测）

    返回 (动作, 说明)：
      "reject" —— 偏差荒谬（超过 24 小时护栏），绝不校正
      "step"   —— 偏差太大，拨表一次（会跳变，但仅此一次）
      "slew"   —— 偏差适中，慢慢调（无跳变，推荐路径）
      "stop"   —— 已对准，停止微调恢复正常走时
    """
    if not offset_is_sane(offset):
        return "reject", "偏差超出安全上限"
    try:
        off = abs(float(offset))
    except (TypeError, ValueError):
        return "reject", "偏差非法"
    thr = step_threshold if step_threshold is not None else CLOCK_STEP_THRESHOLD
    if off > thr:
        return "step", "偏差 %.3f 秒超过步进阈值 %.3f 秒" % (off, thr)
    # 偏差在“可微调范围”内：优先慢慢调；若用户关闭了微调，则退回步进校正
    # （注意不能落到 stop——那样这点偏差就永远不校正了）。
    if off > CLOCK_SLEW_MIN_OFFSET:
        enabled = str(cfg.get("slewEnabled", "1")).strip().lower() in ("1", "true", "yes", "on")
        if enabled:
            return "slew", "偏差 %.3f 秒，平滑微调中（不跳变）" % off
        return "step", "微调已关闭，偏差 %.3f 秒改为步进校正" % off
    return "stop", "偏差已对准（≤%.3f 秒）" % CLOCK_SLEW_MIN_OFFSET


# ============ 开机自动启动：计划任务的增删查 ============
def launch_command() -> str:
    """构造计划任务要执行的完整命令行（含引号），仅用于界面/日志展示。

    - 打包运行：直接用 exe 自身路径；
    - 源码运行：用"当前解释器 + 本脚本路径"，便于开发期也能验证该功能。
    路径可能含空格与中文（如 ...\\客户端工具\\NTPClient.exe），故展示时加引号。
    """
    cmd, args = launch_parts()  # 取可执行文件与参数
    return ('"%s" %s' % (cmd, args)).strip()  # 拼成一行可读形式


def launch_parts():
    """返回计划任务的动作二元组 (可执行文件路径, 参数串)。

    用 XML 方式创建任务时，可执行文件与参数是**两个独立字段**，
    因此这里不能像命令行方式那样把引号写进去（那会让引号变成文件名的一部分）。
    """
    if getattr(sys, "frozen", False):  # PyInstaller 打包运行态
        return sys.executable, AUTOSTART_ARG  # exe 自身 + 静默参数
    # 源码运行态：解释器 + 脚本路径；脚本路径可能含空格，故这里仍需引号（属参数的一部分）
    return sys.executable, '"%s" %s' % (os.path.abspath(sys.argv[0]), AUTOSTART_ARG)


def _xml_escape(text: str) -> str:
    """转义 XML 特殊字符（Windows 路径一般不含，但防御性处理，避免任务 XML 解析失败）。"""
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))


# 计划任务定义模板（Task Scheduler 1.2 schema）。
# 为什么不用更简单的 `schtasks /SC ONLOGON /RL HIGHEST` 命令行方式创建：
# 命令行方式无法控制下面两个关键设置，而它们的默认值对本程序**都是坑**：
#   ① ExecutionTimeLimit —— 默认 72 小时后强制结束任务。客户端是常驻托盘程序，
#      跑满 3 天就会被系统静默杀掉、从此不再授时，且现场几乎不可能发现。
#      故必须显式设为 PT0S（无时间限制）。
#   ② DisallowStartIfOnBatteries —— 默认"电池供电时不启动"。笔记本/一体机拔掉电源
#      或电池老化时，自启动会悄无声息地失效。故显式关闭该限制。
# 另外 StartWhenAvailable=true 让"错过触发时刻"的任务在条件恢复后尽快补启。
AUTOSTART_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>NTP 授时客户端：登录后自动在后台静默运行并校时</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>%(delay)s</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>HighestAvailable</RunLevel>
      <LogonType>InteractiveToken</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%(cmd)s</Command>
      <Arguments>%(args)s</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def _decode_console(raw: bytes) -> str:
    """解码 schtasks 的控制台输出。

    为什么需要多编码尝试：schtasks 的普通输出按控制台代码页（中文系统为 GBK）编码，
    而 /XML 输出可能带 UTF-16 的 BOM。写死单一编码会在其中一种情形下变成乱码，
    导致错误信息无法阅读（甚至误判正则匹配失败）。
    """
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # 带 UTF-16 BOM
        return raw.decode("utf-16", "replace")  # 交给 utf-16 自行判断字节序
    for enc in ("gbk", "utf-8"):  # 依次尝试
        try:
            return raw.decode(enc)  # 成功即返回
        except UnicodeDecodeError:
            continue  # 换下一种编码
    return raw.decode("gbk", "replace")  # 最终兜底：替换无法解码的字节


def _run_schtasks(args: list, timeout: int = 15):
    """执行 schtasks.exe 并返回 (返回码, 输出文本)。

    用 shell=False + 参数列表调用：避免经过 cmd.exe 再次解析引号（路径含空格时
    极易被拆错）。schtasks 的 stdout/stderr 统一按控制台编码解析。
    """
    try:
        r = subprocess.run(["schtasks"] + args, capture_output=True, timeout=timeout)
    except Exception as e:  # 命令不存在 / 超时等
        return 1, "调用 schtasks 失败：%s" % e
    out = _decode_console((r.stdout or b"") + (r.stderr or b"")).strip()  # 合并两路输出
    return r.returncode, out


def is_autostart_enabled() -> bool:
    """查询计划任务是否存在。

    以 Windows 的**实际任务状态**为准，而不是另存一份 ini 开关 —— 否则用户从
    "任务计划程序"里手工删掉任务后，界面会与实际不符（显示已开启但其实没有）。
    """
    rc, _ = _run_schtasks(["/Query", "/TN", AUTOSTART_TASK], timeout=10)
    return rc == 0  # 返回码 0 表示任务存在


def query_autostart_command() -> str:
    """回读计划任务实际记录的命令行（用于校验是否真的指向本程序）；读取失败返回空串。"""
    rc, out = _run_schtasks(["/Query", "/TN", AUTOSTART_TASK, "/XML"], timeout=10)
    if rc != 0:
        return ""
    m = re.search(r"<Command>(.*?)</Command>", out, re.S)  # 可执行文件
    cmd = m.group(1).strip() if m else ""
    m2 = re.search(r"<Arguments>(.*?)</Arguments>", out, re.S)  # 参数
    args = m2.group(1).strip() if m2 else ""
    return (cmd + " " + args).strip()


def enable_autostart():
    """创建"登录时自动启动"的计划任务，返回 (是否成功, 提示信息)。

    采用 XML（而非 schtasks 命令行参数）创建任务，因为命令行方式**无法设置**
    ExecutionTimeLimit 与电池策略，而这两个默认值对本程序都是坑 —— 详见 AUTOSTART_XML
    上方的注释（默认 72 小时强杀常驻客户端、默认电池供电不启动）。
    """
    cmd, args = launch_parts()  # 动作：可执行文件与参数（XML 中是两个独立字段）
    xml = AUTOSTART_XML % {
        "delay": AUTOSTART_DELAY_ISO,  # 登录后延迟时长（ISO 8601）
        "cmd": _xml_escape(cmd),  # 可执行文件路径
        "args": _xml_escape(args),  # 启动参数
    }
    # schtasks /XML 要求文件为 Unicode(UTF-16)，故用临时文件传递，用完即删。
    fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="ntpcli_task_")  # 建临时文件
    os.close(fd)  # 关闭 mkstemp 给的句柄，改用 open 写入以便指定编码
    rc, out = 1, "创建任务时发生异常"  # 先给默认值，避免 finally 后引用未赋值变量
    try:
        with open(xml_path, "w", encoding="utf-16") as f:  # 必须 UTF-16，否则 schtasks 报错
            f.write(xml)
        rc, out = _run_schtasks(["/Create", "/TN", AUTOSTART_TASK,
                                 "/XML", xml_path, "/F"])  # /F = 同名覆盖，保证可重复执行
    except Exception as e:  # 写临时文件失败等
        return False, "生成任务定义失败：%s" % e
    finally:
        try:
            os.remove(xml_path)  # 清理临时文件
        except OSError:
            pass

    if rc != 0:  # 创建失败（权限不足 / 组策略限制等）
        return False, out or "schtasks 返回码 %d" % rc
    # 回读校验：任务必须存在，且命令行确实指向本程序。
    # 必要性：任务"创建成功但什么都不执行"属于**静默失败**，现场极难发现，
    # 只有回读系统记录才能真正确认它生效。
    if not is_autostart_enabled():  # 任务没建成
        return False, "任务创建后回读校验失败（任务不存在）"
    actual = query_autostart_command()  # 回读系统里实际记录的命令行
    exe_name = os.path.basename(sys.executable).lower()  # 期望出现的程序名
    if actual and exe_name not in actual.lower():  # 命令行里没有本程序名
        return False, "任务已创建但命令行异常：\n%s" % actual
    return True, out


def disable_autostart():
    """删除开机自启动计划任务，返回 (是否成功, 提示信息)。"""
    rc, out = _run_schtasks(["/Delete", "/TN", AUTOSTART_TASK, "/F"])
    if rc != 0:  # 删除失败
        return False, out or "schtasks 返回码 %d" % rc
    if is_autostart_enabled():  # 回读校验：任务应已消失
        return False, "任务删除后回读校验失败（任务仍然存在）"
    return True, out


def _autostart_points_here(actual: str) -> bool:
    """判断回读到的任务命令行是否确实指向"当前正在运行的这个程序"。

    比较时统一小写并抹平正反斜杠差异 —— Windows 路径两种写法等价，
    但字符串比较会误判成"指向别处"，进而触发一次无谓的重建。
    """
    if not actual:
        return False  # 读不到内容：不能断言指向正确
    norm = actual.replace("/", "\\").lower()
    here = os.path.abspath(sys.executable).replace("/", "\\").lower()
    if here not in norm:  # 连解释器/exe 路径都对不上
        return False
    if not getattr(sys, "frozen", False):  # 源码运行态还要看脚本路径是否一致
        script = os.path.abspath(sys.argv[0]).replace("/", "\\").lower()
        if script and script not in norm:
            return False
    return True


def _autostart_target_exists(actual: str) -> bool:
    """判断任务记录的可执行文件在磁盘上是否仍然存在。

    用于区分两种"指向别处"：
      · 指向的程序**已不存在**（目录被改名/迁移/删除）→ 是真失效，必须重建；
      · 指向的程序**仍然存在**（本机同时有两份客户端，如开发机上的源码副本 +
        已部署的 exe）→ 那是另一份合法安装，不该被当前这份运行实例强行改掉。
    拿不准（解析不出路径）时返回 True，即"当作还存在"，采取保守的不动策略。
    """
    txt = actual.strip()
    if not txt:
        return True
    path = ""
    if txt.startswith('"'):  # 带引号：取第一对引号内的内容
        end = txt.find('"', 1)
        path = txt[1:end] if end > 0 else ""
    else:  # 不带引号：取第一个空格之前的部分
        path = txt.split(" ", 1)[0]
    if not path:
        return True  # 解析不出来就别动手
    try:
        return os.path.exists(path)
    except (OSError, ValueError):
        return True  # 路径非法（如含非法字符）同样按保守处理


def ensure_autostart_intact():
    """校验「开机自动启动」计划任务是否仍指向当前程序；**确实失效**时原地重建。

    【为什么必须做这一步】远程升级本身不改动 exe 的路径与文件名，任务天然继续有效 ——
    但下列情形会让任务指向一个"已经不存在的程序"，而终端上表现为"升级后再也不自启"，
    且系统、面板都不会报任何错，是最难排查的一类静默失效：
      · 现场把程序目录整体改名或迁移（如从"客户端工具"挪到 D:\\NTP）；
      · 客户端重装到新目录，旧任务残留；
      · 曾以源码方式试运行过，任务里记的是 python.exe + 早已不存在的旧脚本路径。
    因此每次启动都做一次极轻量的回读校验（两次 schtasks 查询，约几十毫秒，放在后台线程）。

    【为什么任务不存在时什么都不做】是否开启自启动是用户的选择，程序不得替用户决定。
    【为什么要多一道"目标是否还存在"的判断】否则在同时存有两份客户端的机器上
    （开发机的源码副本 + 已部署的 exe），先启动的那份会把另一份的合法配置改掉。
    """
    try:
        if not is_autostart_enabled():  # 用户没开自启动：保持现状，不擅自创建
            return
        actual = query_autostart_command()  # 回读任务里实际记录的命令行
        if not actual:  # 读不到（权限受限/组策略）：保守跳过，避免误删误建
            logging.warning("自启动任务回读失败，本次跳过校验")
            return
        if _autostart_points_here(actual):  # 指向正确：绝大多数情况都走这里
            logging.info("自启动任务校验通过：%s", actual)
            return
        if _autostart_target_exists(actual):  # 指向另一份仍然存在的程序：不是失效，不动它
            logging.info("自启动任务指向另一份仍然存在的程序，保持不动：%s", actual)
            return
        ok, msg = enable_autostart()  # 确认失效：用当前路径重建（/F 同名覆盖）
        if ok:
            logging.warning("自启动任务原指向的程序已不存在（%s），已按当前路径重建", actual)
        else:
            logging.error("自启动任务重建失败（原指向 %s）：%s", actual, msg)
    except Exception as e:  # 校验失败绝不能影响主程序启动
        logging.warning("自启动任务校验异常：%s", e)


# ============ 运行日志 ============
LOG_DIR = os.path.join(app_dir(), "logs")  # 日志目录（exe 同级，便于现场直接查看）
LOG_PATH = os.path.join(LOG_DIR, "client.log")  # 主日志文件


def setup_logging():
    """初始化文件日志（按大小轮转）。

    为什么客户端必须有日志：它是无人值守的托盘程序，出问题时界面上往往什么都看不到
    （尤其 --silent 启动时连窗口都不显示）。没有日志，现场只能靠猜。
    为什么必须轮转：常驻程序会长期运行，无轮转的日志迟早把磁盘写满。
    """
    try:
        os.makedirs(LOG_DIR, exist_ok=True)  # 目录不存在则创建
        root = logging.getLogger()  # 根日志器
        root.setLevel(logging.INFO)  # 记录 INFO 及以上级别
        if any(isinstance(h, logging.handlers.RotatingFileHandler) for h in root.handlers):
            return  # 已初始化过（避免重复添加处理器导致每条日志写两遍）
        h = logging.handlers.RotatingFileHandler(  # 单文件 1MB，保留 3 个备份
            LOG_PATH, maxBytes=1024 * 1024, backupCount=3, encoding="utf-8")
        h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        root.addHandler(h)
    except OSError:
        pass  # 目录不可写时静默降级：绝不能因为写不了日志就让程序起不来


# ============ 机器码（客户端在中心侧的唯一标识） ============
def machine_code() -> str:
    """生成稳定的机器码，格式 XXXX-XXXX-XXXX-XXXX。

    为什么用机器码而不是 IP 或主机名：
      · IP     —— 现场多为 DHCP，重启后可能变化，中心会当成一台新机器；
      · 主机名 —— 可能重复，也可能被随手改掉；
      · 硬件指纹 —— 参与计算的网卡地址与系统盘卷序列号在系统生命周期内稳定。
    这与服务器端授权用的机器码是同一套思路（两者各自独立计算，互不影响）。
    """
    parts = []
    try:
        parts.append(str(uuid.getnode()))  # 网卡地址（取不到时 Python 会给随机值，故需其他项兜底）
    except Exception:
        pass
    parts.append(platform.node())  # 主机名
    try:  # 系统盘卷序列号：除重装系统外基本不变，是很可靠的稳定项
        import win32api
        parts.append(str(win32api.GetVolumeInformation("C:\\")[1]))  # 元组第 2 项即卷序列号
    except Exception:
        pass
    digest = hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest().upper()
    return "%s-%s-%s-%s" % (digest[0:4], digest[4:8], digest[8:12], digest[12:16])  # 便于人工抄写核对


# ============ 本机 MAC 地址（上报给中心用于设备台账） ============
# 缓存：MAC 在机器生命周期内基本不变，没必要每次心跳都查一次 WMI（约 100ms）。
_MAC_CACHE = {"value": "", "at": 0.0}
_MAC_CACHE_TTL = 3600.0   # 1 小时复查一次即可（网卡热插拔/换 IP 的场景也不影响上报值）


def _local_ip_for_route(target_host="8.8.8.8", target_port=53) -> str:
    """用 UDP connect 取得"与 target 通信时实际使用的本机 IPv4"（不真发包）。

    connect 对 UDP 不会真的发送数据，但会让内核按路由表选源地址，
    于是 getsockname() 给出的就是"实际在用的那块网卡"的 IP。
    """
    try:
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.settimeout(0.3)
        sk.connect((target_host, target_port))
        ip = sk.getsockname()[0]
        sk.close()
        return ip
    except OSError:
        return ""


def _mac_via_wmi() -> str:
    """用 WMI 查出**实际通信网卡**的 MAC（主方案）。

    为什么用 WMI 而不是 iphlpapi 的 GetAdaptersAddresses
    --------------------------------------------------
    GetAdaptersAddresses 的 IP_ADAPTER_ADDRESSES 结构体首个字段是 union，
    ctypes 无法表达；手抄布局在 32 位 Python 上会因对齐差异读出垃圾指针甚至
    直接崩溃（开发机上实测多次段错误）。而本客户端**本来就依赖 pywin32**，
    WMI 是现成且稳定的一条路，不必再与 ctypes 的结构体布局较劲。

    选网卡的判据
    -----------
    先用 UDP connect 拿到"与中心通信实际用的本机 IP"，再在启用网卡的列表里
    按该 IP 匹配 —— 这样选中的必然是**正在通信的那块**，
    而不是 VMware / Hyper-V / 蓝牙这类虚拟网卡。

    实测（本机同时装有 VMware/Hyper-V/WLAN/蓝牙）：
      uuid.getnode()      → A0:E7:0B:83:68:C2  ← 蓝牙虚拟网卡（错的）
      本方案              → A0:E7:0B:83:68:BE  ← Intel Wi-Fi 6E AX210（对的）
    """
    try:
        import win32com.client
    except Exception:
        return ""
    try:
        wmi = win32com.client.GetObject(r"winmgmts:\\.\root\CIMV2")
    except Exception:
        return ""
    try:
        nics = []
        for nic in wmi.ExecQuery(
                "SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = True"):
            mac = str(nic.MACAddress or "").strip().upper()
            ips = [str(x) for x in (nic.IPAddress or [])]
            desc = str(nic.Description or "")
            if mac and ":" in mac:
                nics.append((mac, ips, desc))
    except Exception:
        return ""
    if not nics:
        return ""

    # 1) 优先按"实际通信 IP"精确匹配
    lip = _local_ip_for_route()
    if lip:
        for mac, ips, _desc in nics:
            if lip in ips:
                return mac
    # 2) 退而求其次：挑一个**非虚拟**网卡（描述里含 VMware/Hyper-V/Virtual/蓝牙 的排除）
    for mac, _ips, desc in nics:
        low = desc.lower()
        if not any(k in low for k in ("vmware", "hyper-v", "virtual", "bluetooth", "tap-windows", "loopback")):
            return mac
    # 3) 再退：取列表第一个
    return nics[0][0]


def _mac_via_uuid() -> str:
    """兜底：uuid.getnode() 取到的网卡地址。

    局限：它返回的是**任意一块**网卡的 MAC（按注册顺序），不保证是实际通信的那块 ——
    实测本机装 VMware/Hyper-V/蓝牙时它给出的是蓝牙虚拟网卡的 MAC，
    与设备实际身份对不上。因此仅作为最后的兜底。
    """
    try:
        node = uuid.getnode()
    except Exception:
        return ""
    if (node >> 40) & 1:
        return ""   # 多播位置 1 = 随机生成的值，不是真实 MAC
    s = "%012X" % node
    return ":".join(s[i:i + 2] for i in range(0, 12, 2))


def local_mac(force: bool = False) -> str:
    """取本机"实际通信网卡"的 MAC 地址，格式 AA:BB:CC:DD:EE:FF。

    为什么要有这个
    --------------
    服务端只能从**本机 ARP 邻居表**查到客户端的 MAC，而 ARP 表只覆盖同一二层网段 ——
    跨路由的客户端在中心侧永远查不到（表里是网关的 MAC）。
    让客户端**自己上报** MAC 就绕开了这个物理限制：不管中间隔几层路由，
    中心都能显示这台终端的真实 MAC。

    取不到时返回空串 —— 中心据此显示「—」，绝不编造。
    """
    now = time.time()
    if not force and _MAC_CACHE["value"] and (now - _MAC_CACHE["at"]) < _MAC_CACHE_TTL:
        return _MAC_CACHE["value"]
    mac = _mac_via_wmi() or _mac_via_uuid()
    if mac:
        _MAC_CACHE["value"] = mac
        _MAC_CACHE["at"] = now
    return mac


# ============ 内置服务端（NTP / Modbus，v2.0.0） ============
# 【为什么客户端也要当服务端】
# 现场常见"一台工控机既对中心校时，又给下位 PLC/触摸屏报时"的拓扑。
# 让客户端自带 NTP / Modbus 服务端，就不必在每台机器上再装一套服务端软件。
# 两者都**默认关闭**：不主动开启时，客户端行为与旧版本完全一致。
MODBUS_REG_COUNT = 12  # 与中心实现一致：8 个时间 word + 4 个状态 word


class RequestStats:
    """按来源 IP 汇总请求次数（NTP / Modbus 各一份）。

    为什么要聚合而不是逐条记：客户端要向中心上报，若把每条请求都带上，
    心跳报文会随运行时间无限膨胀；聚合后报文大小恒定。
    """

    def __init__(self, limit=200):
        self.limit = limit  # 最多保留多少个不同来源 IP（防止被扫描撑爆内存）
        self.lock = threading.Lock()
        self.items = {}  # ip -> {ip, port, count, first, last}
        self.total = 0  # 累计请求总数（包含未单独保留的 IP）

    def note(self, ip: str, port: int):
        """记录一次请求（线程安全）。"""
        now = time.time()
        with self.lock:
            self.total += 1
            item = self.items.get(ip)
            if item is None:
                if len(self.items) >= self.limit:
                    return  # 超过条目上限：只计总数，不再新增明细（避免内存无界增长）
                item = {"ip": ip, "port": int(port or 0), "count": 0,
                        "first": now, "last": now}
                self.items[ip] = item
            item["port"] = int(port or 0)
            item["count"] += 1
            item["last"] = now

    def snapshot(self, max_items: int = 50) -> dict:
        """导出上报给中心的聚合快照（最近活跃的若干来源）。"""
        with self.lock:
            rows = sorted(self.items.values(), key=lambda x: -x["last"])[:max_items]
            return {"total": self.total, "clients": [dict(r) for r in rows]}


def _ntp_stamp(ts: float) -> bytes:
    """把 Unix 时间戳打包成 NTP 64 位时间戳（1900 纪元）。"""
    sec = int(ts + NTP_DELTA)
    frac = int((ts % 1) * 2 ** 32)
    return struct.pack("!II", sec & 0xFFFFFFFF, frac & 0xFFFFFFFF)


def build_ntp_reply(req: bytes, recv_ts: float, send_ts: float = None) -> bytes:
    """构造一条 NTP 服务端应答（纯函数，便于单测）。

    请求里的 Transmit Timestamp 必须原样放进应答的 Origin Timestamp，
    客户端据此计算往返延迟；漏掉会让标准 NTP 客户端算出错误的偏差。
    """
    vn = (req[0] >> 3) & 0x07 if req else 4
    if vn == 0:
        vn = 4
    send_ts = time.time() if send_ts is None else send_ts
    pkt = bytearray(48)
    pkt[0] = (0 << 6) | (vn << 3) | 4  # LI=0, VN, Mode=4（服务端）
    pkt[1] = 2  # stratum：本机作为二级时间源
    pkt[2] = req[2] if len(req) > 2 else 6  # poll
    pkt[3] = 0xFA  # precision = -6（约 15ms，保守值）
    pkt[12:16] = b"LOCL"  # reference id：本地时钟
    pkt[16:24] = _ntp_stamp(send_ts)  # reference timestamp
    origin = bytes(req[40:48]) if len(req) >= 48 else b"\x00" * 8
    pkt[24:32] = origin  # origin = 请求的 transmit
    pkt[32:40] = _ntp_stamp(recv_ts)  # receive
    pkt[40:48] = _ntp_stamp(send_ts)  # transmit
    return bytes(pkt)


def build_client_modbus_registers(dt, offset, synced: bool, fail_count: int) -> list:
    """生成与中心完全一致的 12 个保持寄存器（纯函数，便于单测）。

    排布：+0 年 +1 月 +2 日 +3 时 +4 分 +5 秒 +6 毫秒 +7 星期
          +8 告警状态字 +9 偏移(ms, int16 补码) +10 连续失败轮数 +11 状态码
    状态码：0 正常 / 3 尚未同步成功（客户端没有 holdover 概念，故不使用 1/2/4）。
    """
    regs = [dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second,
            int(dt.microsecond / 1000), dt.isoweekday()]
    word = 0
    if fail_count > 0:
        word |= 0x0001  # bit0：存在同步失败
    if offset is not None and abs(offset) > 1.0:
        word |= 0x0002  # bit1：偏差超过 1 秒
    if not synced:
        word |= 0x0010  # bit4：尚未同步成功
    if word & ~0x0020:
        word |= 0x8000  # bit15：综合告警
    off_ms = 0 if offset is None else int(round(offset * 1000.0))
    off_ms = max(-32000, min(32000, off_ms))
    regs += [word, off_ms & 0xFFFF, min(max(fail_count, 0), 0xFFFF), 0 if synced else 3]
    return regs


class LocalServices:
    """客户端内置的 NTP 服务端与 Modbus TCP 服务端（均可独立开关）。

    对外只暴露 start / stop / reconfigure / snapshot / update_sync，
    内部各服务端各占一个后台线程；端口绑定失败只记录错误，不影响授时主流程。
    """

    def __init__(self, cfg: "Config"):
        self.cfg = cfg
        # 两个服务各用独立的停止事件：重配时只停旧线程，不能影响另一个服务；
        # 且停止事件按"代"传递，旧线程退出时不会把新线程的监听状态改回 False。
        self._ntp_stop = threading.Event()
        self._modbus_stop = threading.Event()
        self._lock = threading.Lock()
        self._ntp_thread = None
        self._modbus_thread = None
        self._ntp_sock = None
        self._modbus_sock = None
        self._modbus_conns = set()
        self.ntp_stats = RequestStats()
        self.modbus_stats = RequestStats()
        self.ntp_error = ""
        self.modbus_error = ""
        self.ntp_listening = False
        self.modbus_listening = False
        self.synced = False
        self.last_offset = None
        self.last_delay = None
        self.sync_fail_count = 0
        self._state_lock = threading.Lock()
        self._active = {"ntp": None, "modbus": None}  # 实际生效的端口（用于判断是否需重启）

    # ---------- 状态 ----------
    def update_sync(self, offset, delay, ok: bool):
        """同步线程每完成一轮调用一次，供 Modbus 状态寄存器与心跳上报使用。"""
        with self._state_lock:
            self.last_offset = offset
            self.last_delay = delay
            if ok:
                self.synced = True
                self.sync_fail_count = 0
            else:
                self.sync_fail_count = min(self.sync_fail_count + 1, 0xFFFF)

    def _flag(self, key: str) -> bool:
        return str(self.cfg.data.get(key, "0")).strip().lower() in ("1", "true", "yes", "on")

    def snapshot(self) -> dict:
        """生成心跳里上报的服务状态与下游请求统计。"""
        return {
            "ntp": {
                "enabled": self._flag("ntpserver_enabled"),
                "port": self.cfg.get_int("ntpserver_port", NTP_SERVER_DEFAULT_PORT, 1, 65535),
                "listening": self.ntp_listening,
                "error": self.ntp_error,
                "stats": self.ntp_stats.snapshot(),
            },
            "modbus": {
                "enabled": self._flag("modbus_enabled"),
                "port": self.cfg.get_int("modbus_port", MODBUS_DEFAULT_PORT, 1, 65535),
                "unit_id": self.cfg.get_int("modbus_unit_id", 1, 0, 255),
                "base_addr": self.cfg.get_int("modbus_base_addr", 0, 0, 65535),
                "listening": self.modbus_listening,
                "error": self.modbus_error,
                "stats": self.modbus_stats.snapshot(),
            },
        }

    # ---------- 生命周期 ----------
    def start(self):
        """按当前配置启动已启用的服务。"""
        self.reconfigure()

    def stop(self):
        """停止全部服务（程序退出时调用）。"""
        self._ntp_stop.set()
        self._modbus_stop.set()
        self._close_sockets()

    def reconfigure(self):
        """配置变化后重启服务（enable / 端口改动才真正重启）。

        放到后台线程执行：关闭监听 socket 需要等线程从 recv 超时中醒来（最多 0.5 秒），
        不能在界面线程里同步等待。
        """
        threading.Thread(target=self._reconfigure_worker, daemon=True).start()

    def _reconfigure_worker(self):
        want = {
            "ntp": self._flag("ntpserver_enabled"),
            "modbus": self._flag("modbus_enabled"),
        }
        ports = {
            "ntp": self.cfg.get_int("ntpserver_port", NTP_SERVER_DEFAULT_PORT, 1, 65535),
            "modbus": self.cfg.get_int("modbus_port", MODBUS_DEFAULT_PORT, 1, 65535),
        }
        with self._lock:
            restart = {}
            for kind in ("ntp", "modbus"):
                thread = self._ntp_thread if kind == "ntp" else self._modbus_thread
                running = thread is not None and thread.is_alive()  # 线程已退出（如端口被占）不算运行中
                if want[kind] and (not running or self._active.get(kind) != ports[kind]):
                    restart[kind] = True
                elif not want[kind] and running:
                    restart[kind] = False
            if not restart:
                return
            self._ntp_stop.set()  # 让现有线程退出
            self._modbus_stop.set()
            self._close_sockets()
            for t in (self._ntp_thread, self._modbus_thread):
                if t is not None and t.is_alive():
                    t.join(timeout=1.5)
            self._ntp_thread = self._modbus_thread = None
            self._active = {"ntp": None, "modbus": None}
            self.ntp_listening = self.modbus_listening = False
            if want["ntp"]:
                self._start_ntp(ports["ntp"])
            if want["modbus"]:
                self._start_modbus(ports["modbus"])

    def _close_sockets(self):
        """关闭监听 socket，促使阻塞中的 accept/recvfrom 尽快返回。"""
        for attr in ("_ntp_sock", "_modbus_sock"):
            sock = getattr(self, attr, None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                setattr(self, attr, None)
        for conn in list(self._modbus_conns):
            try:
                conn.close()
            except OSError:
                pass
        self._modbus_conns.clear()

    # ---------- NTP 服务端 ----------
    def _start_ntp(self, port):
        self.ntp_error = ""
        stop_event = threading.Event()
        t = threading.Thread(target=self._ntp_loop, args=(port, stop_event), daemon=True)
        self._active["ntp"] = port  # 先登记再启动：线程若绑定失败会自行清空，避免"假运行"
        self._ntp_thread = t
        self._ntp_stop = stop_event
        t.start()

    def _ntp_loop(self, port, stop_event):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", port))
        except OSError as e:
            self.ntp_error = "监听 UDP %d 失败：%s" % (port, e)
            logging.error(self.ntp_error)
            sock.close()
            if self._ntp_stop is stop_event:  # 绑定失败：清空登记，允许下次重配时重试
                self._active["ntp"] = None
                self.ntp_listening = False
            return
        sock.settimeout(0.5)
        self._ntp_sock = sock
        self.ntp_listening = True
        logging.info("内置 NTP 服务端已启动：UDP %d", port)
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 48:
                continue
            try:
                reply = build_ntp_reply(data, time.time())
                sock.sendto(reply, addr)
                self.ntp_stats.note(addr[0], addr[1])
            except OSError:
                continue
        try:
            sock.close()
        except OSError:
            pass
        if self._ntp_stop is stop_event:  # 只有"当前这一代"线程才能改状态，避免旧线程覆盖新线程
            self._active["ntp"] = None
            self.ntp_listening = False

    # ---------- Modbus TCP 服务端 ----------
    def _start_modbus(self, port):
        self.modbus_error = ""
        stop_event = threading.Event()
        t = threading.Thread(target=self._modbus_loop, args=(port, stop_event), daemon=True)
        self._active["modbus"] = port  # 先登记再启动（理由同 NTP）
        self._modbus_thread = t
        self._modbus_stop = stop_event
        t.start()

    def _modbus_loop(self, port, stop_event):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("", port))
            srv.listen(8)
        except OSError as e:
            self.modbus_error = "监听 TCP %d 失败：%s" % (port, e)
            logging.error(self.modbus_error)
            srv.close()
            if self._modbus_stop is stop_event:  # 绑定失败：清空登记，允许下次重配时重试
                self._active["modbus"] = None
                self.modbus_listening = False
            return
        srv.settimeout(0.5)
        self._modbus_sock = srv
        self.modbus_listening = True
        logging.info("内置 Modbus TCP 服务端已启动：TCP %d", port)
        while not stop_event.is_set():
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._modbus_conns.add(conn)
            threading.Thread(target=self._modbus_conn, args=(conn, addr, stop_event),
                             daemon=True).start()
        try:
            srv.close()
        except OSError:
            pass
        if self._modbus_stop is stop_event:  # 旧线程不得覆盖新线程的监听状态
            self._active["modbus"] = None
            self.modbus_listening = False

    def _modbus_conn(self, conn, addr, stop_event):
        """处理一条 Modbus TCP 连接（支持同连接连续多次请求）。"""
        conn.settimeout(30.0)
        try:
            while not stop_event.is_set():
                head = self._recv_exact(conn, 8)
                if not head:
                    break
                tid, pid, length, unit, func = struct.unpack("!HHHBB", head)
                body = self._recv_exact(conn, max(0, length - 2)) if length >= 2 else b""
                req = head + body
                resp = self._modbus_handle(req, tid, pid, unit, func, addr)
                if resp:
                    conn.sendall(resp)
                    if len(resp) > 9:  # 正常响应才计入有效请求
                        self.modbus_stats.note(addr[0], addr[1])
        except (OSError, struct.error):
            pass
        finally:
            self._modbus_conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(conn, n: int) -> bytes:
        """从 TCP 流中精确读取 n 字节；对端关闭时返回空串。"""
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf += chunk
        return buf

    def _modbus_handle(self, req, tid, pid, unit, func, addr):
        """生成 Modbus 响应；非法请求按规范返回异常码（与中心实现一致）。"""
        expected_unit = self.cfg.get_int("modbus_unit_id", 1, 0, 255)
        base = self.cfg.get_int("modbus_base_addr", 0, 0, 65535)

        def exc(code):
            return struct.pack("!HHHB", tid, pid, 5, unit) + bytes([func | 0x80, code])

        if pid != 0:
            return b""
        if len(req) < 12:
            return b""
        if unit != expected_unit:
            return b""  # 非本站地址：保持静默（Modbus 规范）
        if func != 0x03:
            return exc(0x01)
        start_addr, qty = struct.unpack("!HH", req[8:12])
        if qty < 1 or qty > 125 or qty > MODBUS_REG_COUNT or start_addr < base \
                or start_addr + qty > base + MODBUS_REG_COUNT:
            return exc(0x02)
        with self._state_lock:
            offset = self.last_offset
            synced = self.synced
            fails = self.sync_fail_count
        regs = build_client_modbus_registers(datetime.datetime.now(), offset, synced, fails)
        first = start_addr - base
        payload = struct.pack("!B", qty * 2) + b"".join(
            struct.pack("!H", regs[first + i] & 0xFFFF) for i in range(qty))
        pdu = bytes([func]) + payload
        return struct.pack("!HHHB", tid, pid, len(pdu) + 1, unit) + pdu


# ============ 单实例保护 ============
def acquire_single_instance():
    """尝试获取单实例互斥体，返回 (是否为唯一实例, 互斥体句柄)。

    为什么必须有：升级流程是"旧进程退出 → 外部替换文件 → 拉起新进程"，而计划任务、
    用户手动双击、升级拉起这三条路径随时可能同时发生。没有互斥时会出现两个实例同时校时、
    两个托盘图标；更严重的是两个进程可能同时执行升级替换，把程序文件搞坏。
    """
    try:
        import win32api
        import win32con
        import win32event
        win32api.SetLastError(0)  # 必须清零：否则读到的是上一次调用残留的错误码
        handle = win32event.CreateMutex(None, False, MUTEX_NAME)  # 创建或打开同名互斥体
        already = (win32api.GetLastError() == win32con.ERROR_ALREADY_EXISTS)  # 183 = 已存在
        return (not already), handle
    except Exception:
        return True, None  # 互斥机制不可用时放行（宁可多开一个，也不能让程序起不来）


def activate_existing_window(title: str) -> bool:
    """把已在运行实例的窗口唤到前台（静默启动时窗口是隐藏的，需先显示再置前）。"""
    try:
        import win32con
        import win32gui
        hwnd = win32gui.FindWindow(None, title)  # 按窗口标题查找（隐藏窗口同样能找到）
        if not hwnd:
            return False
        win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)  # 隐藏→显示、最小化→还原
        win32gui.SetForegroundWindow(hwnd)  # 置前
        return True
    except Exception:
        return False


# ============ 远程升级：下载、校验、替换与回滚 ============
UPGRADE_MARK = ".upgrade.json"  # 升级结果待上报标记（新版本启动后据此向中心回报成败）
# "新版本已成功启动" 健康标记。存在的意义见 build_upgrade_bat() 的说明：
# 外层批处理靠"它是否被写出来"区分"新版本启动即崩"与"新版本正常运行后正常退出"。
UPGRADE_HEALTH = ".upgrade_started"


def upgrade_mark_path() -> str:
    """升级标记文件的完整路径。"""
    return os.path.join(app_dir(), UPGRADE_MARK)


def upgrade_health_path() -> str:
    """健康标记文件的完整路径（由新版本启动成功后写出）。"""
    return os.path.join(app_dir(), UPGRADE_HEALTH)


def mark_upgrade_healthy():
    """写出"本程序已成功启动"的健康标记（启动流程走完全部初始化后调用）。

    仅用于自升级的可靠性判定，正常运行时留着无副作用（下次启动覆盖写）。
    为什么需要它：外层升级批处理必须区分两种"新版本退出了"：
      · 启动即崩 —— 必须回滚到旧版本，否则终端失联；
      · 正常启动、跑了一段时间后用户主动退出（托盘右键"退出"）—— 绝不能回滚，
        否则一台已经升级成功的终端会在用户退出时被悄悄换回旧版本，
        而面板上仍显示"升级成功"，两边长期不一致且无人察觉。
    旧实现只判断"批处理自己启动的那个进程退出了没"，无法区分这两种情况，
    因此会在第二种情况下误回滚。加上这个由新版本自己写出的标记后判定才是确定的。
    """
    try:
        with open(upgrade_health_path(), "w", encoding="utf-8") as f:
            json.dump({"version": CLIENT_VERSION, "ts": time.time()}, f, ensure_ascii=False)
    except OSError as e:  # 写不出标记不能影响主流程（最多是升级判定退化为保守回滚）
        logging.warning("写入升级健康标记失败（不影响本次运行）：%s", e)


def check_pending_upgrade():
    """检查是否存在「待验证的升级」，返回需上报给中心的结果字典；不存在则返回 None。

    为什么需要这个标记：升级是否成功，只有"新版本真的启动并跑到这里"才算证明。
    流程是：升级前写标记 → 新版本启动时读到它 → 版本号与目标一致即判成功；
    不一致即判失败（典型情形是批处理已把旧版本回滚回来）。
    读完立即删除，保证结果只上报一次。
    """
    path = upgrade_mark_path()
    if not os.path.isfile(path):
        return None
    data = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    try:
        os.remove(path)  # 读完即删
    except OSError:
        pass
    target = str(data.get("target_version") or "")
    ok = bool(target) and (CLIENT_VERSION == target)  # 版本一致即视为升级成功
    msg = ("升级成功，当前版本 %s" % CLIENT_VERSION) if ok else \
        ("升级未生效：目标 %s，实际 %s（通常为已回滚到旧版本）" % (target or "?", CLIENT_VERSION))
    return {"version": target, "ok": ok, "msg": msg, "from": data.get("from_version", "")}


def download_upgrade(url: str, key: str, dest: str):
    """下载升级包到 dest，返回 (是否成功, 说明)。

    为什么下载到"与目标同目录的 .new"而不是系统临时目录：后续替换是**改名**操作，
    只有同卷才能原子完成；跨盘改名会退化成"复制 + 删除"，中途失败就留下半个 exe。
    校验两道：SHA256 保证传输完整，PE 架构保证不会把 64 位包推给 32 位终端。
    """
    req = urllib.request.Request(url, headers={"X-Client-Key": key})
    expected_sha, expected_ver, total = "", "", 0
    h = hashlib.sha256()
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # 包约 10MB，超时给足
            expected_sha = (resp.headers.get("X-Pkg-Sha256") or "").strip().lower()
            expected_ver = (resp.headers.get("X-Pkg-Version") or "").strip()
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    h.update(chunk)
                    total += len(chunk)
    except (urllib.error.URLError, OSError, ValueError) as e:
        _safe_remove(dest)  # 半截文件必须清掉，否则下次会误当成完整包
        return False, "下载失败：%s" % e
    if expected_sha and h.hexdigest().lower() != expected_sha:  # 完整性校验
        _safe_remove(dest)
        return False, "升级包校验失败（SHA256 不符），已丢弃"
    try:  # 架构校验：读 PE 头，必须是 32 位（0x14C），否则现场根本跑不起来
        with open(dest, "rb") as f:
            head = f.read(1024)
        pe_off = struct.unpack_from("<I", head, 0x3C)[0]
        machine = struct.unpack_from("<H", head, pe_off + 4)[0]
    except (OSError, struct.error, IndexError) as e:
        _safe_remove(dest)
        return False, "升级包不是有效的可执行文件：%s" % e
    if machine != 0x14C:
        _safe_remove(dest)
        return False, "升级包架构不是 32 位（0x%X），已丢弃" % machine
    return True, "已下载 %d 字节（版本 %s）" % (total, expected_ver or "未知")


def _safe_remove(path: str):
    """删除文件并吞掉异常（清理动作失败不应影响主流程判断）。"""
    try:
        os.remove(path)
    except OSError:
        pass


def build_upgrade_bat(pid: int, exe_path: str, work_dir: str, log_path: str,
                      health_path: str = "") -> str:
    """生成升级辅助批处理的内容（纯函数，便于单元测试）。

    批处理承担五段逻辑：
      ① 等旧进程退出（最多 60 秒，防止旧进程卡死导致无限等待）；
      ② 把当前 exe 改名为 .old（Windows 允许**重命名**正在运行的 exe，但不允许覆盖），
         再把 .new 改名为正式名；
      ③ 拉起新版本。**这里刻意用直接执行而不是 start**：直接执行会让 cmd.exe 一直存活到
         新实例退出，正好满足 PyInstaller onefile 启动器"父进程必须可读且不能被立即回收"
         的要求；若用 start 拉起，cmd 立刻退出，新实例会报
         "failed to obtain executable path for parent process" 而拒绝启动。
      ④ 判定本次升级是否成功 —— **依据是新版本有没有写出健康标记文件**，而不是
         "批处理拉起的进程退出了没有"：
           · 有健康标记 → 新版本确实跑起来过，属"正常启动、之后正常退出"（例如用户在托盘
             右键退出），升级成功，删掉 .old 收工；
           · 没有健康标记 → 新版本启动即崩，立即把旧版本换回来（终端不至于彻底失联）。
         这个区分是必须的：若只按"进程退出了"判定，一台升级成功的终端会在用户退出时
         被悄悄换回旧版本，而面板上仍显示升级成功 —— 两边长期不一致且无人察觉。
      ⑤ 回滚时保留 .failed 便于事后取证。

    前置变量清空（第 1~3 行）：PyInstaller onefile 用 _PYI*/_MEI* 环境变量在父子进程间
    传递状态，若被新实例继承，它会误判"自己已经是子进程"而跳过解包、转去校验父进程。
    """
    return (
        "@echo off\r\n"
        "rem clear PyInstaller inter-process env vars\r\n"
        "set _PYI_PARENT_PROCESS_LEVEL=\r\n"
        "set _PYI_APPLICATION_HOME_DIR=\r\n"
        "set _MEIPASS2=\r\n"
        "cd /d \"%(work)s\"\r\n"
        "set /a n=0\r\n"
        ":waittoexit\r\n"
        "tasklist /FI \"PID eq %(pid)d\" 2>nul | find \"%(pid)d\" >nul\r\n"
        "if errorlevel 1 goto ready\r\n"
        "set /a n=%%n%%+1\r\n"
        "if %%n%% GEQ 60 goto ready\r\n"
        "ping -n 2 127.0.0.1 >nul\r\n"
        "goto waittoexit\r\n"
        ":ready\r\n"
        "if exist \"NTPClient.exe.old\" del /q \"NTPClient.exe.old\" >nul 2>&1\r\n"
        "del /q \"%(health)s\" >nul 2>&1\r\n"
        "move /y \"NTPClient.exe\" \"NTPClient.exe.old\" >nul 2>&1\r\n"
        "move /y \"NTPClient.exe.new\" \"NTPClient.exe\" >nul 2>&1\r\n"
        "if errorlevel 1 goto rollback\r\n"
        "\"%(exe)s\" --silent > \"%(log)s\" 2>&1\r\n"
        "if exist \"%(health)s\" goto upgraded\r\n"
        "if exist \"NTPClient.exe.old\" (\r\n"
        "  move /y \"NTPClient.exe\" \"NTPClient.exe.failed\" >nul 2>&1\r\n"
        "  move /y \"NTPClient.exe.old\" \"NTPClient.exe\" >nul 2>&1\r\n"
        "  \"%(exe)s\" --silent >> \"%(log)s\" 2>&1\r\n"
        ")\r\n"
        "exit /b 0\r\n"
        ":upgraded\r\n"
        "rem 新版本曾成功启动过，升级成立：丢弃旧版本备份，绝不回滚\r\n"
        "del /q \"NTPClient.exe.old\" >nul 2>&1\r\n"
        "exit /b 0\r\n"
        ":rollback\r\n"
        "if exist \"NTPClient.exe.old\" move /y \"NTPClient.exe.old\" \"NTPClient.exe\" >nul 2>&1\r\n"
        "del /q \"NTPClient.exe.new\" >nul 2>&1\r\n"
        "\"%(exe)s\" --silent >> \"%(log)s\" 2>&1\r\n"
        "exit /b 1\r\n"
    ) % {"work": work_dir, "pid": pid, "health": health_path or UPGRADE_HEALTH,
         "exe": exe_path, "log": log_path}


# ============ 与中心的通信（心跳 + 指令执行） ============
class CenterLink:
    """与中心服务器的通信：心跳上报 + 领取并执行指令（配置下发 / 版本升级）。

    设计要点：
      · 完全独立于 UI 线程 —— 界面卡住、甚至静默启动下根本没有界面时，心跳照常进行；
      · 一切网络失败只写日志、绝不弹窗 —— 现场无人值守，弹窗没人点，反而会阻塞逻辑；
      · 配置下发即时生效；升级指令交给外部批处理（会终止当前进程）。
    """

    def __init__(self, cfg: "Config", on_config_applied=None, services=None):
        self.cfg = cfg  # 配置对象（与界面共用同一份，改完立即生效）
        self.on_config_applied = on_config_applied  # 配置生效后的回调（通知界面刷新）
        self.services = services  # 内置服务端（可为 None：单测/无服务场景）
        self.last_offset = None  # 最近一次同步偏差（秒），随心跳上报
        self.last_delay = None  # 最近一次同步往返延迟（秒）
        self.applied_rev = 0  # 已应用的配置版本号（内存态：重启后重领一次，幂等无害）
        self.last_ok_at = None  # 最近一次成功心跳的时刻（界面据此显示"中心在线/未连接"）
        self.active = False  # 是否已启用并启动心跳（未配置中心地址或密钥时为 False）
        self._stop = False  # 停止标志
        self._pending = None  # 待上报的一次性结果（如升级包下载失败）

    # ---------- 地址与请求 ----------
    def base_url(self) -> str:
        """拼出中心的基础 URL（兼容现场直接填写完整 http:// 地址的情况）。"""
        addr = str(self.cfg.get("center_address", "")).strip()
        if not addr:
            return ""
        if "://" in addr:  # 现场直接填了完整 URL
            return addr.rstrip("/")
        port = self.cfg.get_int("center_port", CENTER_DEFAULT_PORT, 1, 65535)
        return "http://%s:%d" % (addr, port)

    def _post(self, path: str, payload: dict):
        """POST JSON 到中心并返回响应字典；任何失败都只记日志并返回 None。"""
        url = self.base_url() + path
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url, data=body, method="POST",
            headers={"Content-Type": "application/json; charset=utf-8"})
        try:
            with urllib.request.urlopen(req, timeout=CENTER_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:  # 中心明确返回了错误码（密钥错、功能未开等）
            detail = ""
            try:
                detail = e.read().decode("utf-8", "replace")[:200]
            except Exception:
                pass
            logging.warning("中心返回错误 %s：%s", e.code, detail)
        except (urllib.error.URLError, OSError, ValueError) as e:  # 网络不可达或响应非 JSON
            logging.warning("无法连接中心 %s：%s", url, e)
        return None

    # ---------- 生命周期 ----------
    def start(self):
        """启动心跳线程（未配置中心地址或密钥时不启动）。"""
        if not self.cfg.center_ready():
            logging.info("未配置中心地址或密钥，集中管理不启用（仅本机授时）")
            return
        logging.info("已启用集中管理：中心 %s，本机机器码 %s", self.base_url(), machine_code())
        self.active = True  # 标记已启用，供界面显示状态
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        """通知心跳线程退出（退出程序时调用）。"""
        self._stop = True

    def _loop(self):
        """心跳主循环：按间隔执行一次心跳。"""
        while not self._stop:
            try:
                self._once()
            except Exception as e:  # 心跳异常绝不能让整个程序崩掉
                logging.warning("心跳处理异常：%s", e)
            interval = self.cfg.get_int("center_heartbeat", CENTER_DEFAULT_HEARTBEAT, 10, 3600)
            for _ in range(interval * 2):  # 以 0.5 秒为粒度休眠，退出时能迅速响应
                if self._stop:
                    return
                time.sleep(0.5)

    def _once(self):
        """执行一次心跳，并按响应处理配置下发与升级指令。"""
        if not self.cfg.center_ready():  # 配置可能在运行中被改掉
            return
        payload = {
            "machine_code": machine_code(),
            "hostname": platform.node(),
            "custom_name": str(self.cfg.get("custom_name", "") or "").strip(),
            "client_version": CLIENT_VERSION,
            "os": "%s %s" % (platform.system(), platform.release()),
            "key": self.cfg.get("center_key", ""),
            "applied_rev": self.applied_rev,
            "autostart": bool(is_autostart_enabled()),
            "last_offset": self.last_offset,
            "last_delay": self.last_delay,
            # 本机 MAC：中心侧的 ARP 邻居表只覆盖同一网段，跨路由时查不到；
            # 由客户端自报才能在中心侧稳定显示这台终端的真实 MAC。
            # 取不到时为空串，中心显示「—」（绝不编造）。
            "mac": local_mac(),
        }
        if self.services is not None:  # 内置服务端状态 + 下游请求聚合统计（v2.0.0）
            try:
                payload["services"] = self.services.snapshot()
            except Exception as e:
                logging.debug("采集内置服务端状态失败：%s", e)
        # 升级结果只在"新版本真的跑起来了"时才存在（见 check_pending_upgrade 的说明）。
        # 该函数**读取后即删除**标记文件，所以必须先把它落到内存：万一这一轮心跳发不出去，
        # 下一轮还能补报；否则网络抖动一次就把结果永久丢掉，中心会一直显示"升级中"。
        if self._pending is None:
            self._pending = check_pending_upgrade()
        pending = self._pending  # 本轮要上报的内容（None 表示无）
        if pending:
            payload["upgrade_result"] = pending
            logging.info("上报升级结果：%s", pending.get("msg"))
        data = self._post("/api/client/heartbeat", payload)
        if not data or not data.get("ok"):
            return  # 失败则保留 self._pending，等下一轮心跳重试
        self.last_ok_at = time.time()  # 记下成功时刻，界面据此判断中心是否在线
        if pending:
            self._pending = None  # 中心已确认收到，之后不再重复上报
        # 中心可修改本机显示名称并随心跳下发；本地记录后下次心跳继续沿用（优先级最高）。
        dn = data.get("display_name")
        if dn is not None:
            dn = str(dn).strip()
            if dn != str(self.cfg.get("center_name", "") or "").strip():
                self.cfg.data["center_name"] = dn
                if self.cfg.save():
                    logging.info("已应用中心下发的显示名称：%s", dn or "（空，回退自定义名称/计算机名）")
                    if self.on_config_applied:
                        try:
                            self.on_config_applied()
                        except Exception:
                            pass
        # 中心可在响应顶层直接指定心跳间隔（属"运行节奏"而非"授时参数"，故不走配置下发通道）。
        # 上限 3600 秒：防止某次误配把心跳拉到几小时，导致指令下发形同失联。
        top_hb = data.get("heartbeat_interval")
        if top_hb not in (None, ""):
            try:
                iv = int(top_hb)
                if 10 <= iv <= 3600 and str(self.cfg.data.get("center_heartbeat", "")) != str(iv):
                    self.cfg.data["center_heartbeat"] = str(iv)
                    self.cfg.save()
                    logging.info("按中心要求调整心跳间隔为 %d 秒", iv)
            except (TypeError, ValueError):
                pass  # 非法值忽略，沿用原间隔
        if data.get("config"):  # 配置下发
            self.apply_config(data.get("config") or {}, int(data.get("config_rev") or 0))
        if data.get("upgrade"):  # 升级指令
            self.do_upgrade(data.get("upgrade") or {})

    # ---------- 指令处理 ----------
    def apply_config(self, conf: dict, rev: int):
        """应用中心下发的配置：合并写入 System.ini；无实际变化则不落盘。"""
        changed = []
        # v2.0.0 起中心还能下发内置服务端开关与 Modbus 参数，统一按字符串键处理。
        for k in ("ntpserver", "synctime", "timeOffset",
                  "ntpserver_enabled", "ntpserver_port",
                  "modbus_enabled", "modbus_port", "modbus_unit_id", "modbus_base_addr",
                  # v2.0.1：平滑微调三个开关也支持中心统一下发
                  "slewEnabled", "slewStepThreshold", "slewMaxPpm"):
            v = conf.get(k)
            if v is None or str(v).strip() == "":
                continue  # 空值表示该项不下发
            if str(self.cfg.data.get(k, "")) != str(v).strip():
                self.cfg.data[k] = str(v).strip()
                changed.append(k)
        hb = conf.get("heartbeat_interval")
        if hb is not None and str(hb).strip() != "":
            if str(self.cfg.data.get("center_heartbeat", "")) != str(hb).strip():
                self.cfg.data["center_heartbeat"] = str(hb).strip()
                changed.append("heartbeat_interval")
        self.applied_rev = rev  # 无论是否落盘都记下版本号，避免每轮心跳重复处理同一版本
        if not changed:
            logging.info("中心配置 rev=%d 与本地一致，无需改动", rev)
            return
        if self.cfg.save():
            logging.info("已应用中心下发的配置（rev=%d）：%s", rev, ", ".join(changed))
            if self.on_config_applied:  # 通知界面刷新地址与间隔
                try:
                    self.on_config_applied()
                except Exception:
                    pass
        else:
            logging.error("中心配置写入 System.ini 失败（程序目录可能不可写）")

    def _report(self, version: str, ok: bool, msg: str):
        """把一次性的升级结果记在内存中，由下一次心跳带给中心。"""
        self._pending = {"version": version, "ok": ok, "msg": msg}

    def do_upgrade(self, info: dict):
        """执行升级：下载 → 校验 → 写标记 → 生成批处理 → 退出进程（由批处理完成替换）。"""
        ver = str(info.get("version") or "")
        if ver and ver == CLIENT_VERSION:  # 版本已一致（可能是上一轮残留的指令）
            logging.info("客户端已是目标版本 %s，忽略升级指令", ver)
            return
        if not getattr(sys, "frozen", False):
            logging.warning("当前为源码运行模式，跳过升级（该流程仅对打包后的 exe 生效）")
            self._report(ver, False, "源码运行模式不支持自升级")
            return
        exe = os.path.abspath(sys.executable)  # 打包态：exe 自身路径
        work = os.path.dirname(exe)  # 程序所在目录
        new_path = os.path.join(work, "NTPClient.exe.new")  # 与目标同目录，保证改名是同卷原子操作
        url = self.base_url() + str(info.get("url") or "/api/client/pkg")
        logging.warning("开始下载升级包：%s → v%s", url, ver)
        ok, msg = download_upgrade(url, self.cfg.get("center_key", ""), new_path)
        if not ok:
            logging.error("升级包下载失败：%s", msg)
            self._report(ver, False, msg)  # 上报失败，中心据此停止重复下发
            return
        logging.info("升级包已就绪：%s", msg)
        try:  # 写"待验证"标记：新版本启动后据此向中心回报升级结果
            with open(upgrade_mark_path(), "w", encoding="utf-8") as f:
                json.dump({"target_version": ver, "from_version": CLIENT_VERSION,
                           "ts": time.time()}, f, ensure_ascii=False)
        except OSError as e:
            logging.error("写入升级标记失败：%s", e)
            return
        bat = os.path.join(tempfile.gettempdir(), "ntpclient_upgrade.bat")
        try:  # 批处理用 GBK 写出，避免 cmd 按 OEM 代码页解析导致中文乱码
            with open(bat, "w", encoding="gbk", errors="replace") as f:
                f.write(build_upgrade_bat(os.getpid(), exe, work,
                                          os.path.join(LOG_DIR, "upgrade_console.log"),
                                          upgrade_health_path()))
        except OSError as e:
            logging.error("生成升级批处理失败：%s", e)
            return
        # 必须经 cmd /c start /B 启动：直接用 Popen 拉起的批处理会随本进程退出被连带终止。
        # 环境变量必须剔除 _PYI*/_MEI*：PyInstaller onefile 靠它们传递父子进程状态，
        # 被新实例继承后会误判"自己已是子进程"而拒绝启动（报 parent process has different executable）。
        clean_env = {k: v for k, v in os.environ.items()
                     if not k.startswith("_PYI") and not k.startswith("_MEI")}
        try:
            subprocess.Popen(["cmd", "/c", "start", "", "/B", bat], env=clean_env,
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0x00000008),
                             close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            logging.error("启动升级批处理失败：%s", e)
            return
        logging.warning("升级流程已启动，本进程即将退出以便批处理替换文件")
        time.sleep(1.0)  # 留出时间让批处理进入等待循环，避免它刚启动就与本进程抢文件
        os._exit(0)  # 直接退出：不跑 tkinter 清理逻辑，减少与替换操作的文件抢占


# ============ 系统托盘（依赖 pywin32） ============
class Tray:
    """系统托盘图标：最小化到托盘，右键菜单可显示主界面或退出。

    为什么要托盘：原程序即采用"启动后最小化到托盘、常驻后台授时"的形态，
    现场部署后不应长期占用任务栏。
    实现要点：Windows 托盘依赖"窗口 + 消息循环"，且**消息循环必须与创建窗口在
    同一线程**；因此窗口在本类自己的工作线程内创建，不能放到主线程（主线程归 tkinter）。
    """

    WM_TRAY = 0x0400 + 20  # 自定义托盘消息号

    def __init__(self, title: str, on_show, on_exit):
        """启动托盘线程，并等待图标注册完成。"""
        self.title = title  # 悬停提示文本
        self.on_show = on_show  # "显示主界面"回调
        self.on_exit = on_exit  # "退出"回调
        self.hwnd = None  # 托盘隐藏窗口句柄（线程内创建）
        self._mods = None  # win32 模块引用（线程内保存）
        self._thread = threading.Thread(target=self._run, daemon=True)  # 托盘线程
        self._thread.start()  # 启动
        for _ in range(100):  # 最多等 2 秒，等图标注册完成
            if self.hwnd is not None:  # 已就绪
                break  # 退出等待
            time.sleep(0.02)  # 轮询间隔

    def _run(self):
        """托盘线程主体：创建隐藏窗口、注册托盘图标、进入消息循环。"""
        import win32api
        import win32con
        import win32gui

        self._mods = (win32api, win32con, win32gui)  # 保存模块引用供回调使用
        wc = win32gui.WNDCLASS()  # 定义窗口类
        wc.hInstance = win32api.GetModuleHandle(None)  # 当前模块句柄
        wc.lpszClassName = "NtpClientTrayWnd"  # 类名
        wc.lpfnWndProc = self._wnd_proc  # 消息处理函数
        atom = win32gui.RegisterClass(wc)  # 注册窗口类
        hwnd = win32gui.CreateWindow(  # 创建不可见窗口作为消息载体
            atom, "tray", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)
        hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)  # 系统默认图标
        win32gui.Shell_NotifyIcon(  # 注册托盘图标
            win32gui.NIM_ADD,
            (hwnd, 0, win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
             self.WM_TRAY, hicon, self.title))
        self.hwnd = hwnd  # 标记就绪
        win32gui.PumpMessages()  # 阻塞消息循环（收到 WM_QUIT 后返回）

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        """托盘窗口消息处理：左键显示主界面，右键弹出菜单。"""
        win32api, win32con, win32gui = self._mods  # 取出模块
        if msg == self.WM_TRAY:  # 托盘事件
            if lparam in (win32con.WM_LBUTTONDBLCLK, win32con.WM_LBUTTONUP):  # 左键：显示
                self.on_show()  # 回调
            elif lparam == win32con.WM_RBUTTONUP:  # 右键：菜单
                menu = win32gui.CreatePopupMenu()  # 创建弹出菜单
                win32gui.AppendMenu(menu, win32con.MF_STRING, 1, "显示主界面")  # 项1
                win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")  # 分隔线
                win32gui.AppendMenu(menu, win32con.MF_STRING, 2, "退出")  # 项2
                x, y = win32gui.GetCursorPos()  # 光标位置
                win32gui.SetForegroundWindow(hwnd)  # 保证菜单可正常关闭
                # ★ TPM_RETURNCMD 是必须的，不是可选优化（本项目实测踩过，见下）：
                #   Win32 的 TrackPopupMenu **只有在带 TPM_RETURNCMD 时**才"返回被选中的
                #   菜单项 ID"；不带时它返回的是 BOOL（成功与否，成功即 1），真正的命令
                #   是通过 WM_COMMAND 发给宿主窗口的。若漏掉这个 flag，返回值恒为 1 →
                #   下面 `cmd == 1` 永远成立、`cmd == 2` 永远不成立，
                #   表现为「点"退出"反而把主界面弹出来」，而且"显示主界面"看起来是好的，
                #   把缺陷掩盖住（现场反馈就是"退出功能无效"）。
                #   实测：不带 → 选中第 2 项返回 1；带 → 返回 2。
                # TPM_NONOTIFY 一并加上：既然由返回值自己处理命令，就不要让系统再往
                # 宿主窗口发一份 WM_COMMAND，避免将来有人给 wnd_proc 加 WM_COMMAND 分支时
                # 出现"同一条命令被执行两次"。
                cmd = win32gui.TrackPopupMenu(  # 弹出菜单并取回选择
                    menu, win32con.TPM_LEFTALIGN | win32con.TPM_RETURNCMD | win32con.TPM_NONOTIFY,
                    x, y, 0, hwnd, None)
                win32gui.PostMessage(hwnd, win32con.WM_NULL, 0, 0)  # 结束菜单
                if cmd == 1:  # 显示
                    self.on_show()
                elif cmd == 2:  # 退出
                    self.on_exit()
            return 0  # 已处理
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)  # 其余交默认处理

    def destroy(self):
        """移除托盘图标并结束消息循环（退出前调用，避免残留"幽灵图标"）。"""
        try:
            win32gui = self._mods[2]  # 取出 win32gui
            win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (self.hwnd, 0))  # 删除图标
            win32gui.PostQuitMessage(0)  # 让 PumpMessages 返回，结束线程
        except Exception:
            pass  # 退出阶段忽略清理异常


# ============ 主界面 ============
def make_dot(parent, size: int, color: str, bg: str):
    """生成一个 size×size 的实心圆点（状态指示灯）。

    为什么用 Canvas 而不是"●"字符：字符圆点的实际直径随字体、DPI 缩放变化，
    同一段代码在不同机器上点的大小会不一致；Canvas 画的是真实的像素几何，
    尺寸可预期。返回的 Canvas 用 `set_dot_color()` 改色（item id 固定为 1）。
    """
    c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
    c.create_oval(0, 0, size - 1, size - 1, fill=color, outline=color)
    return c


def set_dot_color(canvas, color: str):
    """改圆点颜色（圆点必须在 make_dot 中创建，item id 为 1）。"""
    canvas.itemconfig(1, fill=color, outline=color)


def fmt_duration(sec: float) -> str:
    """把秒数格式化为可读时长（用于"已连续运行"）。"""
    sec = max(0, int(sec))
    d, rem = divmod(sec, 86400)
    h, m = divmod(rem // 60, 60)
    if d:
        return "%d 天 %d 小时" % (d, h)
    if h:
        return "%d 小时 %d 分钟" % (h, m)
    return "%d 分钟" % m


def fmt_ago(sec: float) -> str:
    """把"距今多少秒"格式化为"N 秒前"这类相对时间。"""
    sec = max(0, int(sec))
    if sec < 60:
        return "%d 秒前" % sec
    if sec < 3600:
        return "%d 分钟前" % (sec // 60)
    if sec < 86400:
        return "%d 小时前" % (sec // 3600)
    return "%d 天前" % (sec // 86400)


def fmt_offset(sec) -> str:
    """把偏差（秒）格式化为自适应单位的字符串。

    为什么自适应：面板/客户端统一用毫秒是为了"逐位核对"小数点，这对正常工况
    （毫秒级）最合适；但偏差护栏拦截的是"服务器时间与本机差几小时"这类荒谬值，
    用毫秒会显示成 +18720000.0 ms —— 一串没人读得出的数字。故超过 1 秒即换单位。
    """
    if sec is None:
        return "—"
    ms = sec * 1000.0
    if abs(ms) < 1000.0:
        return "%+.1f ms" % ms
    if abs(sec) < 3600.0:
        return "%+.2f 秒" % sec
    return "%+.2f 小时" % (sec / 3600.0)


class App:
    """主窗口：主时钟 + 同步状态 + 指标行 + 参数与动作（依《界面设计规范》§5.1）。"""

    def __init__(self, root: tk.Tk, silent: bool = False):
        """构建界面并启动首个同步周期。

        silent=True 表示由"开机自动启动"的计划任务拉起：不弹主窗口，
        直接驻留系统托盘在后台授时（用户双击托盘图标即可唤出界面）。
        """
        self.root = root  # 主窗口
        self.cfg = Config()  # 载入配置
        self._silent = silent  # 是否静默启动（自启动场景）
        self.last_offset = None  # 上次同步偏差（秒）
        self.last_delay = None  # 上次同步往返延迟（秒）
        self.last_result = "尚未同步"  # 上次同步结果描述
        self.last_state = "idle"  # 上次同步状态：ok / warn / err / idle
        self.last_sync_at = None  # 上次同步完成的时刻（Unix 秒，用于"上次同步 xx:xx:xx（N 秒前）"）
        self.cur_interval = self.cfg.get_int("synctime", DEFAULT_INTERVAL, MIN_INTERVAL, 86400)  # 当前生效间隔（秒）
        self._start_mono = time.monotonic()  # 进程启动时刻（单调钟，用于"已连续运行"）
        self.next_sync_at = None  # 下次自动同步时刻（Unix 秒）
        self.syncing = False  # 是否正在同步（防重入）
        self.tray = None  # 托盘对象（可选）
        self._quit = False  # 是否真正退出
        # 工作线程 → UI 线程的动作队列。**tkinter 控件不是线程安全的**：从后台线程直接
        # 调用控件方法（含 root.after）在 CPython 下会抛
        # "RuntimeError: main thread is not in main loop"，轻则界面不更新、重则进程异常。
        # 本项目探针已实测复现，故统一改为"后台线程只往队列里放函数，由主线程的刷新循环执行"。
        self._ui_queue = queue.Queue()
        self.link = None  # 与中心的通信对象（未配置中心时保持 None）

        self._build_ui()  # 构建控件
        self._init_tray()  # 尝试初始化托盘
        if self._silent:  # 静默启动场景
            if self.tray is not None:  # 托盘可用：保持隐藏，用户在托盘里操作
                self.root.withdraw()
            else:  # 托盘不可用（如缺少 pywin32）：必须显示窗口，
                self.root.deiconify()  # 否则程序会"凭空消失"，用户既看不到也无法退出
        self._tick()  # 启动界面刷新
        self.root.after(150, self._load_autostart_state)  # 异步回读自启动的真实状态
        self.root.after(300, lambda: self.sync(manual=False))  # 启动后先同步一次
        # 自启动任务完好性校验放后台线程：要跑两次 schtasks（约几十到几百毫秒），
        # 放主线程会让"双击图标后窗口迟迟不出现"。远程升级后本机路径不应变化，
        # 但目录被迁移/重装过时任务会指向别处，这里静默修好，避免"升级后不再自启"。
        threading.Thread(target=ensure_autostart_intact, daemon=True).start()
        if os.path.isfile(upgrade_mark_path()):  # 上次升级留下待确认标记
            logging.info("检测到上次升级的待确认标记，将在首次心跳时向中心上报结果")
        # 启动与中心的通信（未配置中心地址或密钥时，start() 内部会直接返回）
        # 内置 NTP / Modbus 服务端默认关闭，只有 System.ini 里显式开启才会监听端口。
        self.services = LocalServices(self.cfg)
        self.services.start()
        self.link = CenterLink(self.cfg, on_config_applied=self._on_center_config,
                               services=self.services)
        self.link.start()

    # ---------- 界面构建 ----------
    def _build_ui(self):
        """按《界面设计规范》§5.1 的三段式搭建：主时钟 → 同步状态 → 操作区。

        为什么把最大字号留给时间本身：用户打开这个窗口的唯一目的就是"现在准不准"，
        其余信息（状态、偏差、连接）都是佐证。旧实现把时间与状态放在相近的字号里，
        扫视时抓不到重点；且"状态色"与"状态描述"混在同一行，异常时更难第一时间发现。
        """
        r = self.root  # 简写
        r.title("%s v%s" % (self.cfg.get("caption", APP_TITLE), CLIENT_VERSION))  # 标题含版本，现场核对升级是否生效
        r.configure(bg=COL_BG)  # 深色背景
        r.resizable(False, False)  # 固定尺寸（常驻托盘的小挂件，不需要自由伸缩）

        # ---- ① 主时钟卡：全窗口最大号等宽数字 + 日期 / 星期 / 走时指示 ----
        clk = tk.Frame(r, bg=COL_TIME_BG, highlightthickness=1, highlightbackground=COL_TIME_BORDER)
        clk.pack(fill="x", padx=16, pady=(16, 0))
        self.lbl_hms = tk.Label(clk, text="--:--:--", font=("Consolas", 40, "bold"),
                                bg=COL_TIME_BG, fg=COL_TIME_FG)
        self.lbl_hms.pack(pady=(10, 0))
        self.lbl_ymd = tk.Label(clk, text="----/--/--", font=("Consolas", 13),
                                bg=COL_TIME_BG, fg=COL_TEXT2)
        self.lbl_ymd.pack()
        self.lbl_wk = tk.Label(clk, text="—", font=("Microsoft YaHei", 10),
                               bg=COL_TIME_BG, fg=COL_MUTED)
        self.lbl_wk.pack()
        live = tk.Frame(clk, bg=COL_TIME_BG)  # "本地时钟走时中"一行
        live.pack(pady=(6, 10))
        self.dot_live = make_dot(live, 6, COL_MUTED, COL_TIME_BG)
        self.dot_live.pack(side="left", padx=(0, 5))
        # 这一行说明"显示的时间是本机时钟在走"，不是服务器时间 —— 避免误以为这是对方的时间
        tk.Label(live, text="本地时钟走时中", font=("Microsoft YaHei", 9),
                 bg=COL_TIME_BG, fg=COL_MUTED).pack(side="left")

        # ---- ② 同步状态卡：状态点 + 主状态 + 明细（三段式，取代原来的"两行纯文字"）----
        box = tk.Frame(r, bg=COL_PANEL, highlightthickness=1, highlightbackground=COL_LINE)
        box.pack(fill="x", padx=16, pady=(10, 0))
        tk.Label(box, text="同步状态", font=("Microsoft YaHei", 10, "bold"),
                 bg=COL_PANEL, fg=COL_MUTED, anchor="w").pack(fill="x", padx=14, pady=(10, 4))
        mainline = tk.Frame(box, bg=COL_PANEL)  # 状态点与主状态同一行，形成"点 + 结论"
        mainline.pack(fill="x", padx=14)
        self.dot_state = make_dot(mainline, 11, COL_MUTED, COL_PANEL)
        self.dot_state.pack(side="left", padx=(0, 8))
        self.lbl_state = tk.Label(mainline, text="尚未同步", font=("Microsoft YaHei", 13, "bold"),
                                  bg=COL_PANEL, fg=COL_TEXT, anchor="w", justify="left",
                                  wraplength=440)  # 限定换行宽度：异常说明可能很长，不能让它把窗口撑宽
        self.lbl_state.pack(side="left")
        # 初值就按"三段"给足行数：若这里是单行占位，_tick 换成三行后窗口不够高会把脚注压没
        self.lbl_detail = tk.Label(box, text="上次同步 —\n下次同步 —\n本次偏差 —",
                                   font=("Microsoft YaHei", 9),
                                   bg=COL_PANEL, fg=COL_TEXT2, anchor="w", justify="left",
                                   wraplength=440)
        self.lbl_detail.pack(fill="x", padx=14, pady=(4, 10))

        # ---- ③ 指标行：本次偏移 / 同步间隔 / 中心连接 ----
        # 这三项恰好是现场排障时最先被问到的三个数，独立成格后一眼可读。
        metrics = tk.Frame(r, bg=COL_BG)
        metrics.pack(fill="x", padx=16, pady=(10, 0))
        self.metric_lbl = {}
        for i, (key, cap) in enumerate((("offset", "本次偏移"), ("interval", "同步间隔"), ("center", "中心连接"))):
            cell = tk.Frame(metrics, bg=COL_SUNKEN, highlightthickness=1, highlightbackground=COL_LINE)
            cell.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            metrics.grid_columnconfigure(i, weight=1, uniform="metric")  # 三格等宽
            tk.Label(cell, text=cap, font=("Microsoft YaHei", 8), bg=COL_SUNKEN,
                     fg=COL_MUTED, anchor="w").pack(fill="x", padx=10, pady=(7, 0))
            v = tk.Label(cell, text="—", font=("Consolas", 12, "bold"), bg=COL_SUNKEN,
                         fg=COL_TEXT, anchor="w")
            v.pack(fill="x", padx=10, pady=(0, 8))
            self.metric_lbl[key] = v

        # ---- ④ 操作区：服务器地址 / 同步间隔 / 开机自启动 + 动作按钮 ----
        form = tk.Frame(r, bg=COL_PANEL, highlightthickness=1, highlightbackground=COL_LINE)
        form.pack(fill="x", padx=16, pady=(10, 0))

        # 主窗口这两项是"本次运行生效"的即时参数；点「保存配置」才会写进 System.ini。
        # 旧实现只有即时生效、没有落盘入口，用户改了地址重启后又变回去，且界面上毫无提示 ——
        # 这里把"保存"显式化，并保留「更多设置…」用于时间偏移等低频项。
        def form_row(parent, cap, hint=""):
            row = tk.Frame(parent, bg=COL_PANEL)
            row.pack(fill="x", padx=14, pady=(10, 0))
            tk.Label(row, text=cap, width=15, anchor="w", font=("Microsoft YaHei", 10),
                     bg=COL_PANEL, fg=COL_TEXT2).pack(side="left")
            ent = tk.Entry(row, font=("Consolas", 11), bg=COL_INPUT_BG, fg=COL_INPUT_FG,
                           relief="flat", insertbackground=COL_INPUT_FG,
                           highlightthickness=1, highlightbackground=COL_LINE, highlightcolor=COL_BTN)
            ent.pack(side="left", fill="x", expand=True, ipady=4)
            if hint:  # 右侧说明：把"这个值是什么"直接写在旁边，而不是让人猜
                tk.Label(row, text=hint, font=("Microsoft YaHei", 8),
                         bg=COL_PANEL, fg=COL_MUTED).pack(side="left", padx=(8, 0))
            return ent

        self.ent_server = form_row(form, "NTP 服务器地址", "多台用逗号分隔")
        self.ent_server.insert(0, self.cfg.get("ntpserver", DEFAULT_SERVER))  # 当前值
        self.ent_interval = form_row(form, "同步间隔（秒）", "建议 ≥ 30")
        self.ent_interval.insert(0, self.cfg.get("synctime", str(DEFAULT_INTERVAL)))  # 当前值

        # 开机自启动：底层用计划任务实现（原因见文件开头 AUTOSTART_* 常量说明）。
        # 复选框文字必须带上当前状态 —— 只有滑块颜色变化的开关，用户看不出"到底是开还是关"。
        self.var_autostart = tk.BooleanVar(value=False)  # 初值先置"未开启"，随后异步回读真实状态
        self.chk_autostart = tk.Checkbutton(
            form, text=self._autostart_text(False),
            variable=self.var_autostart, command=self.on_toggle_autostart,
            font=("Microsoft YaHei", 9), bg=COL_PANEL, fg=COL_TEXT2,
            activebackground=COL_PANEL, activeforeground=COL_TEXT,
            selectcolor=COL_SUNKEN, anchor="w", cursor="hand2",
            highlightthickness=0, bd=0)
        self.chk_autostart.pack(fill="x", padx=14, pady=(10, 12))

        acts = tk.Frame(r, bg=COL_BG)  # 动作按钮行
        acts.pack(fill="x", padx=16, pady=(10, 0))
        self.btn_cfg = tk.Button(  # 主按钮：保存配置（一屏内唯一的正向动作）
            acts, text="保存配置", font=("Microsoft YaHei", 10, "bold"), height=1,
            bg=COL_BTN, fg="#ffffff", activebackground=COL_BTN_HOVER, activeforeground="#ffffff",
            relief="flat", cursor="hand2", command=self.save_main_config)
        self.btn_cfg.pack(side="left", fill="x", expand=True, ipady=3)
        self.btn_sync = tk.Button(  # 次要按钮：立即同步
            acts, text="立即同步", font=("Microsoft YaHei", 10), height=1,
            bg=COL_BTN2, fg=COL_BTN2_FG, activebackground=COL_BTN2_HOVER, activeforeground=COL_BTN2_FG,
            relief="flat", cursor="hand2", command=lambda: self.sync(manual=True))
        self.btn_sync.pack(side="left", fill="x", expand=True, ipady=3, padx=(10, 0))
        # 低频项（时间偏移等）走文字入口，避免把主界面塞满
        self.btn_more = tk.Button(
            acts, text="更多设置…", font=("Microsoft YaHei", 9), bd=0,
            bg=COL_BG, fg=COL_LINK, activebackground=COL_BG, activeforeground=COL_LINK,
            relief="flat", cursor="hand2", command=self.open_config)
        self.btn_more.pack(side="left", padx=(10, 0))

        # 脚注初值就给完整文案：空标签会被算成 0 行高，等 _tick 填上文字时窗口已定尺，
        # 结果就是脚注被压成一条缝（本改造过程中实测踩到过）。
        self.lbl_foot = tk.Label(r, text="已连续运行 — · 关闭窗口将最小化到托盘，后台继续授时",
                                 font=("Microsoft YaHei", 8),
                                 bg=COL_BG, fg=COL_MUTED, anchor="w", justify="left")
        self.lbl_foot.pack(fill="x", padx=16, pady=(10, 14))

        r.protocol("WM_DELETE_WINDOW", self.on_close)  # 关闭按钮 → 最小化到托盘
        # 窗口尺寸交给 Tk 按内容自适应：写死 geometry 一旦后续文本变长（状态说明、脚注）
        # 就会有控件被静默裁掉，而且不报任何错。resizable(False, False) 已保证用户改不了尺寸。
        r.update_idletasks()
        r.minsize(r.winfo_reqwidth(), r.winfo_reqheight())  # 兜底：任何情况下都不允许被压扁

    def _autostart_text(self, enabled: bool) -> str:
        """开机自启动复选框的文字：必须说明当前状态，而不是只靠勾选颜色。"""
        return "开机自动启动：%s（登录后在后台静默运行，双击托盘图标可打开本界面）" % (
            "已启用" if enabled else "未启用")

    # ---------- 跨线程的 UI 调度 ----------
    def _ui_call(self, fn):
        """把"要在 UI 线程执行的函数"投递出去（可从任意线程调用）。

        为什么需要：托盘消息循环、同步线程、心跳线程都会产生界面动作（显示窗口、恢复按钮、
        弹结果框）。tkinter 控件只能由创建它的主线程操作，直接跨线程调用会抛
        "main thread is not in main loop"。这里统一走队列，由主线程的 _tick 取出执行。
        若调用方本身就在主线程，则直接执行 —— 少等一轮 500ms，界面响应更跟手。
        """
        if threading.current_thread() is threading.main_thread():
            try:
                fn()  # 已在 UI 线程：直接执行
            except Exception:
                pass  # 窗口正在销毁等情形：忽略
            return
        try:
            self._ui_queue.put(fn)  # 后台线程：交给主线程执行
        except Exception:
            pass  # 队列不可用时忽略，不影响后台线程主逻辑

    def _drain_ui_queue(self):
        """执行工作线程投递过来的全部界面动作（只在主线程调用）。

        放在 _tick 的最前面，是为了保证"退出时请求销毁窗口"这个动作一定会被执行 ——
        它可能是托盘线程投递进来的，而 _quit 置位后 _tick 就不再往下走了。
        """
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                return
            except Exception:
                return
            try:
                fn()
            except Exception:
                pass  # 单个动作失败（如窗口已销毁）不影响后续动作

    # ---------- 托盘 ----------
    def _init_tray(self):
        """初始化托盘；失败（如缺 pywin32）时静默跳过，不影响主功能。"""
        try:
            self.tray = Tray(self.cfg.get("caption", APP_TITLE), self.show_window, self.quit_app)
        except Exception:
            self.tray = None  # 无托盘能力时退化为普通窗口

    def show_window(self):
        """从托盘恢复主窗口（可能在托盘线程被调用，故切回主线程执行）。"""
        self._ui_call(self._do_show)

    def _do_show(self):
        """在主线程中真正显示窗口。"""
        self.root.deiconify()  # 还原
        self.root.lift()  # 置前
        self.root.focus_force()  # 取焦点

    def on_close(self):
        """点击窗口关闭按钮：有托盘则最小化，否则退出。"""
        if self.tray is not None:  # 有托盘：隐藏窗口，后台继续授时
            self.root.withdraw()  # 隐藏
        else:  # 无托盘：直接退出，避免"关不掉"
            self.quit_app()

    def quit_app(self):
        """真正退出：停掉心跳线程、清理托盘、恢复时钟速率并销毁窗口。"""
        self._quit = True  # 标记退出（_tick 据此停止刷新，也就不会再触发自动同步）
        # 关键：退出前必须停掉时钟微调！微调改的是内核级速率，程序关掉不会自动恢复。
        # 若残留“走得偏快/偏慢”的速率，电脑时间会一直偏下去，比不校时后果更严重。
        slew_stop()
        if self.link is not None:  # 通知心跳线程退出，避免带着半截网络请求退出
            try:
                self.link.stop()
            except Exception:
                pass
        if getattr(self, "services", None) is not None:  # 关闭内置服务端监听
            try:
                self.services.stop()
            except Exception:
                pass
        if self.tray is not None:  # 清理托盘
            self.tray.destroy()
        # 销毁窗口的动作统一投递：可能来自托盘线程，也可能来自主线程（关闭按钮）
        self._ui_call(self.root.destroy)

    # ---------- 中心下发配置后的界面同步 ----------
    def _on_center_config(self):
        """中心下发配置并写入 System.ini 成功后的回调。

        **本方法在心跳线程被调用**，因此绝不能直接碰控件：tkinter 控件不是线程安全的，
        跨线程改动轻则界面错乱、重则整个进程挂掉。这里只做一次线程切换。
        """
        self._ui_call(self._apply_center_config_to_ui)  # 切回 UI 线程执行

    def _apply_center_config_to_ui(self):
        """在主线程把最新配置刷进输入框，并按新参数重排下一次自动同步。"""
        if self._quit:  # 已退出，不再动控件
            return
        try:
            srv = str(self.cfg.get("ntpserver", DEFAULT_SERVER))  # 最新服务器地址
            if self.ent_server.get().strip() != srv:  # 与界面显示不一致才改（避免无谓闪动）
                self.ent_server.delete(0, "end")
                self.ent_server.insert(0, srv)
            iv = str(self.cfg.get("synctime", str(DEFAULT_INTERVAL)))  # 最新同步间隔
            if self.ent_interval.get().strip() != iv:
                self.ent_interval.delete(0, "end")
                self.ent_interval.insert(0, iv)
            # 按新间隔重排下一次自动同步：否则本机仍按旧间隔运行，界面看着却是新值
            self.cur_interval = self._read_interval()  # 指标行"同步间隔"同步更新
            self.next_sync_at = time.time() + max(MIN_INTERVAL, self.cur_interval)
            if getattr(self, "services", None) is not None:  # 内置服务端开关/端口可能也变了
                self.services.reconfigure()
            logging.info("界面已同步中心下发的参数：服务器 %s，间隔 %s 秒", srv, iv)
        except Exception as e:  # 刷新失败不影响心跳与授时
            logging.warning("刷新界面参数失败：%s", e)

    # ---------- 开机自动启动 ----------
    def _load_autostart_state(self):
        """异步回读计划任务的真实状态，并同步到复选框。

        为什么要异步：启动时同步调用 schtasks 会阻塞 UI 线程数十至数百毫秒，
        表现为"双击图标后窗口迟迟不出现"。放到后台线程查、查完回主线程写即可。
        """
        def worker():  # 后台查询，避免卡界面
            enabled = is_autostart_enabled()  # 查计划任务是否真的存在
            def apply_state():  # 交回 UI 线程更新控件（勾选态 + 文字说明必须一起变）
                self.var_autostart.set(enabled)
                self.chk_autostart.config(text=self._autostart_text(enabled))
            self._ui_call(apply_state)

        threading.Thread(target=worker, daemon=True).start()

    def on_toggle_autostart(self):
        """用户勾选 / 取消"开机自动启动"。

        勾选状态此刻已被 tkinter 改掉，这里负责把它落到系统上；
        **失败时必须回滚复选框状态** —— 否则会出现"界面显示已开启、系统里其实没有任务"
        的不一致，这类问题在现场极难排查。
        """
        want = self.var_autostart.get()  # 用户期望的目标状态
        self.chk_autostart.config(text=self._autostart_text(want))  # 文字说明同步跟上勾选态

        def worker():  # 后台执行：schtasks 调用耗时不可控，不能占用 UI 线程
            try:  # 兜底捕获：任何异常都必须反馈给用户，否则线程静默死亡后，
                if want:  # ---- 要开启 ----  界面会停在"已开启"的假象上，最难排查
                    ok, msg = enable_autostart()  # 创建计划任务（内部含回读校验）
                    tip = ("已设置开机自动启动。\n\n"
                           "今后每次登录 Windows，程序都会在约 %d 秒后自动在后台运行，"
                           "不弹出主窗口；双击系统托盘图标即可打开本界面。\n\n"
                           "计划任务名：%s" % (AUTOSTART_DELAY_SEC, AUTOSTART_TASK))
                    err = "设置开机自动启动失败：\n%s" % msg
                else:  # ---- 要关闭 ----
                    ok, msg = disable_autostart()  # 删除计划任务（内部含回读校验）
                    tip = "已取消开机自动启动。"
                    err = "取消开机自动启动失败：\n%s" % msg
            except Exception as e:  # 未预期的异常
                ok, tip, err = False, "", "操作失败：%s" % e

            def done():  # 回主线程提示
                if ok:  # 成功
                    messagebox.showinfo("开机自动启动", tip, parent=self.root)
                else:  # 失败：回滚勾选状态 + 文字 + 报错
                    self.var_autostart.set(not want)
                    self.chk_autostart.config(text=self._autostart_text(not want))
                    messagebox.showerror("开机自动启动", err, parent=self.root)

            self._ui_call(done)  # 切回 UI 线程弹窗

        threading.Thread(target=worker, daemon=True).start()

    # ---------- 同步逻辑 ----------
    def sync(self, manual: bool):
        """触发一次同步（后台线程执行，避免阻塞界面）。"""
        if self.syncing:  # 已在同步中
            return
        self.syncing = True  # 置忙
        self.btn_sync.config(state="disabled", text="同步中…")  # 按钮反馈：进行中状态允许动效/改字
        hosts = self.ent_server.get().strip()  # 读取地址（支持逗号分隔多台=冗余）
        interval = self._read_interval()  # 读取并规范化间隔
        threading.Thread(target=self._sync_worker, args=(hosts, interval, manual), daemon=True).start()  # 后台执行

    def _read_interval(self) -> int:
        """从输入框读取同步间隔并夹取到合法范围。"""
        try:
            val = int(float(self.ent_interval.get().strip()))  # 允许 "30" / "30.0"
        except (TypeError, ValueError):
            val = DEFAULT_INTERVAL  # 非法则用默认
        if val < MIN_INTERVAL:  # 下限保护
            val = MIN_INTERVAL
        self.ent_interval.delete(0, "end")  # 回写规范化值
        self.ent_interval.insert(0, str(val))
        return val

    def _sync_worker(self, hosts: str, interval: int, manual: bool):
        """后台同步：多服务器选优 → 校验偏差 → 校时 → 回写界面状态。"""
        try:
            servers = parse_ntp_servers(hosts)  # 逗号/空格分隔的多台服务器
            host, offset, delay, _server_ts = query_ntp_best(servers)  # 选延迟最小者
            self.last_offset, self.last_delay = offset, delay  # 先记指标：即使要拒绝校正也要能看到实际偏差
            # ---- 偏差护栏（安全底线，不可省略）----
            # 服务器本身可能故障而返回错误时间，内网也可能被 ARP 欺骗指向假冒 NTP 源。
            # 若不加拦截，客户端会照着把本机时钟写到几年之后 —— 对工控终端是灾难性后果：
            # 历史数据错乱、定时任务乱触发、证书全部判过期，且现场很难第一时间反应过来。
            # 判据取 24 小时：既能挡住"荒谬值"，又不妨碍确实需要的大幅校正（如主板电池耗尽）。
            step_thr = self.cfg.get_float("slewStepThreshold", CLOCK_STEP_THRESHOLD, low=0.01)
            action, why = choose_clock_action(offset, self.cfg, step_threshold=step_thr)
            if action == "reject":
                self.last_state = "err"  # 判定为失败，界面标红
                self.last_result = ("已拒绝校正：%s 返回的时间与本机相差 %.1f 小时，"
                                    "超过安全上限 %.0f 小时" %
                                    (host, offset / 3600.0, MAX_ACCEPT_OFFSET / 3600.0))
                logging.error("同步被护栏拦截：host=%s offset=%.1f 秒（上限 %.0f 秒），未改动本机时钟",
                              host, offset, MAX_ACCEPT_OFFSET)
            elif action == "step":
                # 偏差太大（或用户关了微调）：停止任何微调，然后把时钟拨到正确时间（这一次会跳）
                slew_stop()
                target = time.time() + offset + self.cfg.get_int("timeOffset", 0)
                applied = set_system_time(target)
                if applied:
                    self.last_state = "ok"
                    self.last_result = "同步成功，已校正本机时钟（偏差较大，本次步进）"
                    logging.info("步进校正：host=%s 偏差 %+.3f 秒，延迟 %.3f 秒", host, offset, delay)
                else:
                    self.last_state = "warn"
                    self.last_result = "已获取时间，但校正失败（请以管理员身份运行）"
                    logging.warning("校时失败（疑似权限不足）：host=%s 偏差 %+.3f 秒", host, offset)
            elif action == "slew":
                # 小偏差：慢慢调，不跳变。使用用户设定的 timeOffset 作为目标偏差的一部分
                eff = offset + self.cfg.get_int("timeOffset", 0)
                if slew_system_clock(eff):
                    self.last_state = "ok"
                    self.last_result = "同步成功，正在平滑校准（无时间跳变）"
                else:
                    # 微调不可用（如权限不足）：退化为一次性步进，保证仍能校上
                    self.last_state = "warn"
                    self.last_result = "平滑微调不可用，已改为步进校正"
                    logging.warning("微调不可用，退化为步进：host=%s 偏差 %+.3f 秒", host, offset)
                    target = time.time() + eff
                    set_system_time(target)
            else:  # stop：偏差极小，已对准
                slew_stop()  # 恢复正常走时速度，别让时钟一直被微调
                self.last_state = "ok"
                self.last_result = "同步成功，时间已对准（无需校正）"
                logging.debug("时间已对准：host=%s 偏差 %+.3f 秒", host, offset)
        except Exception as e:  # 网络异常 / 报文异常
            self.last_state = "err"
            self.last_result = "同步失败：%s" % e
            self.last_offset, self.last_delay = None, None  # 清掉旧值，避免界面显示"上一次"的偏差造成误判
            logging.warning("同步失败：hosts=%s %s", hosts, e)
        finally:  # 无论成败都恢复按钮并安排下一次
            self.syncing = False  # 解除忙标志
            # 记录本次尝试的完成时刻（无论成败）——"上次同步"指的是"上次发起并跑完的一轮"，
            # 失败时也要更新时间，否则界面会停在一个越来越旧的时刻上，掩盖"其实一直在失败"。
            self.last_sync_at = time.time()
            self.cur_interval = interval  # 指标行的"同步间隔"以本轮实际生效值为准
            self.next_sync_at = time.time() + interval  # 下次自动同步时刻（由 _tick 在到点时触发）
            if self.link is not None:  # 把最新偏差交给心跳一并上报给中心
                self.link.last_offset, self.link.last_delay = self.last_offset, self.last_delay
            if getattr(self, "services", None) is not None:  # 供 Modbus 状态寄存器与心跳统计使用
                self.services.update_sync(self.last_offset, self.last_delay,
                                          self.last_state == "ok")
            self._ui_call(lambda: self.btn_sync.config(state="normal", text="立即同步"))  # 恢复按钮
            if manual:  # 手动同步后弹窗提示
                self._ui_call(self._popup_result)

    def _popup_result(self):
        """手动同步完成后弹出结果提示。"""
        if self.last_state == "ok":  # 成功
            messagebox.showinfo("同步结果", "%s\n偏差：%+.3f 秒\n往返延迟：%.3f 秒"
                                % (self.last_result, self.last_offset, self.last_delay))
        else:  # 失败/告警
            messagebox.showwarning("同步结果", self.last_result)

    def save_main_config(self):
        """把主窗口的"服务器地址 / 同步间隔"写入 System.ini，并立即按新配置同步一次。

        【为什么必须有这个动作】旧实现里主窗口的两个输入框只在"本次运行"生效、从不落盘，
        重启后又变回原值，而界面上没有任何提示 —— 用户会以为自己改过了（现场反馈过
        "改了服务器地址，第二天又自己变回去"）。把"保存"做成显式动作后，语义才与界面一致。
        协议里没有的参数（时间偏移等）仍走「更多设置…」。
        """
        host = self.ent_server.get().strip() or DEFAULT_SERVER  # 空值回退默认，避免存成空导致下次无法同步
        iv = self._read_interval()  # 顺手把非法/越界值规范化回输入框
        self.cfg.data["ntpserver"] = host
        self.cfg.data["synctime"] = str(iv)
        if not self.cfg.save():  # 落盘（失败通常是程序目录不可写）
            messagebox.showerror("保存配置", "保存失败，请检查程序目录是否可写：\n%s" % INI_PATH,
                                 parent=self.root)
            return
        self.cur_interval = iv  # 指标行的"同步间隔"立即反映新值
        messagebox.showinfo("保存配置", "已保存到：\n%s\n\n将按新配置立即同步一次。" % INI_PATH,
                            parent=self.root)
        self.sync(manual=False)

    # ---------- 配置对话框 ----------
    def open_config(self):
        """弹出"更多设置"对话框：服务器地址、同步间隔、时间偏移。"""
        win = tk.Toplevel(self.root)  # 子窗口
        win.title("配置")
        win.configure(bg=COL_BG)
        win.resizable(False, False)
        win.transient(self.root)  # 依附主窗
        win.grab_set()  # 模态

        fields = [  # (键名, 标签, 当前值, 说明)
            ("ntpserver", "NTP Server 地址：", self.cfg.get("ntpserver", DEFAULT_SERVER), "域名或 IP，多台用逗号分隔"),
            ("synctime", "同步间隔（秒）：", self.cfg.get("synctime", str(DEFAULT_INTERVAL)), "建议 ≥ 30"),
            ("timeOffset", "时间偏移（秒）：", self.cfg.get("timeOffset", "0"), "0=不增减，可为负"),
            # ---- v2.0.0：注册名称与内置服务端（默认关闭）----
            ("custom_name", "自定义名称：", self.cfg.get("custom_name", ""), "留空=使用计算机名"),
            ("ntpserver_enabled", "内置 NTP 服务：", self.cfg.get("ntpserver_enabled", "0"), "1=启用 0=关闭"),
            ("ntpserver_port", "NTP 服务端口：", self.cfg.get("ntpserver_port", "123"), "默认 123"),
            ("modbus_enabled", "Modbus 服务：", self.cfg.get("modbus_enabled", "0"), "1=启用 0=关闭"),
            ("modbus_port", "Modbus 端口：", self.cfg.get("modbus_port", "5020"), "默认 5020"),
            ("modbus_unit_id", "Modbus 站号：", self.cfg.get("modbus_unit_id", "1"), "默认 1"),
            ("modbus_base_addr", "Modbus 基址：", self.cfg.get("modbus_base_addr", "0"), "默认 0"),
        ]
        entries = {}  # 收集输入框
        for key, label, val, hint in fields:  # 逐项生成
            row = tk.Frame(win, bg=COL_BG)  # 一行
            row.pack(fill="x", padx=16, pady=(12 if key == "ntpserver" else 6, 0))
            tk.Label(row, text=label, width=17, anchor="w", font=("Microsoft YaHei", 10),
                     bg=COL_BG, fg=COL_TEXT2).pack(side="left")  # 标签
            ent = tk.Entry(row, width=22, font=("Consolas", 10), bg=COL_INPUT_BG,
                           fg=COL_INPUT_FG, relief="flat", insertbackground=COL_INPUT_FG,
                           highlightthickness=1, highlightbackground=COL_LINE, highlightcolor=COL_BTN)
            ent.insert(0, val)  # 当前值
            ent.pack(side="left", ipady=3)  # 输入框
            tk.Label(row, text=hint, font=("Microsoft YaHei", 8),
                     bg=COL_BG, fg=COL_MUTED).pack(side="left", padx=(8, 0))  # 提示
            entries[key] = ent  # 记录

        def do_save():
            """保存配置并关闭对话框。"""
            for key, ent in entries.items():  # 逐项写回
                self.cfg.data[key] = ent.get().strip()
            if self.cfg.save():  # 落盘
                self.root.title("%s v%s" % (self.cfg.get("caption", APP_TITLE), CLIENT_VERSION))  # 同步标题
                self.cur_interval = self._read_interval()  # 指标行"同步间隔"同步更新
                if getattr(self, "services", None) is not None:  # 服务开关/端口可能已改
                    self.services.reconfigure()
                messagebox.showinfo("配置", "已保存到：\n%s" % INI_PATH, parent=win)
                win.destroy()  # 关闭
                self.sync(manual=False)  # 按新配置立即同步
            else:
                messagebox.showerror("配置", "保存失败，请检查程序目录是否可写", parent=win)

        bar = tk.Frame(win, bg=COL_BG)  # 按钮栏
        bar.pack(fill="x", padx=16, pady=14)
        tk.Button(bar, text="保存", width=8, font=("Microsoft YaHei", 10, "bold"),
                  bg=COL_BTN, fg="#ffffff", activebackground=COL_BTN_HOVER, activeforeground="#ffffff",
                  relief="flat", cursor="hand2",
                  command=do_save).pack(side="right", ipady=3)  # 主按钮：保存
        tk.Button(bar, text="取消", width=8, font=("Microsoft YaHei", 10),
                  bg=COL_BTN2, fg=COL_BTN2_FG, activebackground=COL_BTN2_HOVER, activeforeground=COL_BTN2_FG,
                  relief="flat", cursor="hand2",
                  command=win.destroy).pack(side="right", padx=(0, 8), ipady=3)  # 次要按钮：取消

    # ---------- 界面刷新 ----------
    def _tick(self):
        """每 500ms 执行一次：先处理工作线程投递的界面动作，再刷新显示并在到点时触发同步。"""
        # 必须先处理队列：退出时"销毁窗口"这个动作可能就是托盘线程放进来的，
        # 而下面一旦检测到 _quit 就直接返回，队列里的事将永远无人执行。
        self._drain_ui_queue()
        if self._quit:  # 已退出则停止刷新
            return  # 同时不再续约定时器，避免窗口销毁后仍被触发而报错
        # 先续约再干活：若下面弹出的模态对话框阻塞了本轮，已排定的下一次刷新仍会照常执行，
        # 界面上的时间显示不会"卡住不动"。
        self.root.after(500, self._tick)

        # ---- 自动同步的真正调度点（历史缺陷修复）----
        # 旧实现只在同步结束后写了一个 next_sync_at，界面据此画倒计时，却从来没有人
        # 在到点时真正发起同步 —— 表现为"倒计时归零后重新开始倒数，但从不校时"，
        # 也就是说：除了启动那一次和用户手点，客户端实际上从不自动同步。工控终端上
        # 这等于授时功能名存实亡。这里把它补成真实的调度。
        # 为什么放在主线程的刷新循环里判断，而不是用 root.after 从同步线程安排下一次：
        # tkinter 不是线程安全的，从工作线程调用 after 会直接抛
        # "RuntimeError: main thread is not in main loop"（本项目探针已实测复现）。
        # 放到这里既在主线程序，又不引入额外定时器，天然与界面倒计时共用同一个时间基准，
        # 不会出现"显示与实际不同步"。
        if (not self.syncing) and self.next_sync_at and time.time() >= self.next_sync_at:
            self.next_sync_at = None  # 先清空：万一 sync() 因故未置忙，不至于每 0.5 秒重复触发
            logging.info("到达自动同步时刻，开始本轮同步")
            self.sync(manual=False)

        now = datetime.datetime.now()  # 同一帧只取一次"现在"，避免跨秒导致时间与倒计时对不上
        self.lbl_hms.config(text=now.strftime("%H:%M:%S"))  # 主时钟：全窗口最大号
        self.lbl_ymd.config(text=now.strftime("%Y-%m-%d"))
        self.lbl_wk.config(text="星期" + "一二三四五六日"[now.weekday()])

        # ---- 主状态：颜色 + 文字双通道 ----
        # 规范 §6.2：状态不能只靠颜色（约 8% 的男性有红绿色觉异常，现场强光下对比度还会下降）。
        # 因此"点变色"始终与"文字说清楚"同时发生。
        color = {"ok": COL_OK, "warn": COL_WARN, "err": COL_ERR}.get(self.last_state, COL_MUTED)
        set_dot_color(self.dot_state, color)
        self.lbl_state.config(text=self.last_result, fg=color)

        # ---- 明细三段：上次同步 / 下次同步 / 本次偏差 ----
        # "下次同步倒计时"是本次改造特意提到状态区的（规范 §5.2 第 1 条）：
        # 用户真正想知道的是"下一次什么时候校"，这个值直接决定他敢不敢走开。
        lines = []
        if self.last_sync_at:
            lines.append("上次同步 %s（%s）" % (
                time.strftime("%H:%M:%S", time.localtime(self.last_sync_at)),
                fmt_ago(time.time() - self.last_sync_at)))
        else:
            lines.append("上次同步 —（尚未发起）")
        if self.next_sync_at:
            lines.append("下次同步 %s（%d 秒后）" % (
                time.strftime("%H:%M:%S", time.localtime(self.next_sync_at)),
                max(0, int(self.next_sync_at - time.time()))))
        elif self.syncing:
            lines.append("下次同步 —（正在同步…）")
        else:
            lines.append("下次同步 —（待安排）")
        if self.last_offset is not None:
            lines.append("本次偏差 %s · 往返延迟 %.1f ms" % (
                fmt_offset(self.last_offset), (self.last_delay or 0.0) * 1000.0))
        lines.append("本机名称 %s" % self.cfg.effective_name())
        self.lbl_detail.config(text="\n".join(lines))

        # ---- 指标行 ----
        self.metric_lbl["offset"].config(text=fmt_offset(self.last_offset))
        self.metric_lbl["interval"].config(text="%d 秒" % self.cur_interval)
        center = self._center_state()
        self.metric_lbl["center"].config(
            text=center,
            fg={"在线": COL_OK, "未连接": COL_WARN}.get(center, COL_MUTED))

        # ---- 脚注 ----
        self.lbl_foot.config(text="已连续运行 %s · 关闭窗口将最小化到托盘，后台继续授时"
                                  % fmt_duration(time.monotonic() - self._start_mono))

    def _center_state(self) -> str:
        """与中心的连接状态：未配置中心 → 未启用；有心跳但过旧 → 未连接。"""
        if self.link is None or not self.link.active:  # 未配置中心地址/密钥
            return "未启用"
        ago = self.link.last_ok_at
        # 判定阈值取 3 倍心跳间隔（最小 180 秒）：偶发一次丢包不该让状态显示成"断开"
        fresh = ago is not None and (time.time() - ago) < max(180, self.link.cfg.get_int(
            "center_heartbeat", CENTER_DEFAULT_HEARTBEAT, 10, 3600) * 3)
        return "在线" if fresh else "未连接"


def _hide_console_if_frozen():
    """隐藏控制台窗口（打包为 console 版时使用）。

    为什么需要：本机安全组件会改写"窗口版" PyInstaller 引导器，导致 exe 无法启动；
    改用 console 引导器可规避，但会先闪出一个黑窗口，这里在进入 UI 前立即隐藏。
    源码运行（python 有控制台）不受影响：仅在打包运行态执行。
    """
    if not getattr(sys, "frozen", False):  # 源码运行：保留控制台，便于看日志
        return
    try:
        import ctypes  # 局部导入：该函数只在打包态调用
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:
        pass  # 隐藏失败不影响主功能（最多留一个黑窗口）


def main():
    """程序入口。

    启动顺序有讲究，不要随意调换：
      ① 初始化日志      —— 之后所有步骤（含单实例判定、自启动校验）都要留痕；
      ② 单实例互斥      —— 必须早于创建窗口，否则第二个实例会先闪出一个窗口再退出；
      ③ 创建窗口并进入事件循环。
    """
    _hide_console_if_frozen()  # 打包为 console 版时，第一时间隐藏黑窗口
    global _INSTANCE_MUTEX  # 互斥体句柄存到模块级，保证整个进程生命周期内不被回收
    silent = AUTOSTART_ARG in sys.argv  # 是否为静默启动（自启动/升级拉起场景）

    # ---- 自检模式：把本机 MAC 写到文件后立即退出（不启动 GUI、不做单实例判定） ----
    # 用途：① 发版前验证**打包后的 exe** 里 win32com 确实可用（源码能跑不代表
    #       打包后能跑 —— 延迟导入的模块可能被 PyInstaller 漏掉）；
    #      ② 现场排查"中心侧 MAC 那一列为空"时，让用户在终端敲一条命令自证。
    # 为什么写文件而不是 print：客户端打包为 console 子系统后启动即隐藏控制台，
    # stdout 现场同样不可见，排障只能靠文件日志。
    if "--print-mac" in sys.argv:
        try:
            out_dir = app_dir()
            if not os.path.isdir(out_dir):
                os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, "mac.txt")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(local_mac())
            try:  # 同时也打到 stdout（源码运行时可见）
                print(local_mac())
            except Exception:
                pass
        except Exception:
            pass
        return

    setup_logging()  # 日志必须最先就绪：无人值守终端出问题时，日志是唯一的现场证据
    # 兜底保险：无论以哪种方式退出（窗口关闭、托盘退出、sys.exit），
    # 都把时钟微调速率恢复成系统默认，避免微调状态残留导致时钟持续偏快/偏慢。
    atexit.register(slew_stop)
    logging.info("NTP 授时客户端启动：版本 %s，模式 %s",
                 CLIENT_VERSION, "静默(--silent)" if silent else "交互(带界面)")

    # ---- 单实例互斥 ----
    # 为什么必须有：升级流程是"旧进程退出 → 外部批处理替换文件 → 拉起新版本"，而计划任务、
    # 用户手动双击、升级拉起这三条路径随时可能撞在一起。不加互斥会出现两个实例同时校时、
    # 两个托盘图标；更糟的是两个进程可能同时执行升级替换，把程序文件改坏导致终端失联。
    unique, mutex = acquire_single_instance()
    if not unique:  # 已有实例在运行
        action = False
        try:  # 把已有实例的窗口唤到前台（它可能正静默驻留托盘，用户双击后却什么都没发生）
            action = activate_existing_window(Config().get("caption", APP_TITLE))
        except Exception:
            action = False
        logging.info("检测到已有实例在运行，已%s，本次启动退出",
                     "唤出其窗口" if action else "尝试唤出窗口但未找到")
        return
    _INSTANCE_MUTEX = mutex  # 持有句柄：一旦释放互斥体，其它实例就能起来了

    root = tk.Tk()  # 创建主窗口
    if silent:  # 静默启动：先隐藏，避免构建界面期间窗口"闪一下"
        root.withdraw()
    App(root, silent=silent)  # 构建应用（内部依托盘可用性决定最终是否显示窗口）
    # 走到这里说明界面与托盘都已建好 —— 对"升级是否成功"而言，这就是"新版本真的跑起来了"。
    # 必须在进入事件循环之前写出健康标记：外层升级批处理据此区分"新版本启动即崩"与
    # "新版本正常启动、之后用户主动退出"，否则已升级成功的终端会在用户退出时被悄悄换回旧版。
    # 详见 mark_upgrade_healthy() 与 build_upgrade_bat() 的说明。
    mark_upgrade_healthy()
    root.mainloop()  # 进入事件循环


if __name__ == "__main__":
    main()
