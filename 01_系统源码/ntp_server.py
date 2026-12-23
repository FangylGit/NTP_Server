#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网 NTP 授时服务器（带客户端监控与日志）
==========================================================
基于 Python 3.8+ 标准库实现，无需安装任何第三方依赖。
版本：见下方 VERSION 常量。

功能：
  1. 在 UDP 123 端口提供标准 NTP 授时服务（兼容 RFC 5905）。
  2. 定期向上游 NTP 服务器同步，自动校准本机时钟偏移。
  3. 把所有客户端请求写入 SQLite 数据库（结构化日志）。
  4. 内置 Web 仪表盘（默认 http://0.0.0.0:18080）实时展示：
       - 服务器状态（层级 / 参考源 / 同步状态 / 本机时间 / 偏移）
       - 客户端连接状态（在线 / 离线、请求次数、首见 / 最近请求时间）
       - 请求总量、近 1 分钟 / 5 分钟速率等统计
       - 实时请求明细日志
  5. 同时输出文本日志文件（logs/ntp_server.log）。

运行：需管理员权限（绑定 123 端口 + 校准系统时钟）。
用法：
  python ntp_server.py                 # 使用 config.ini，默认端口
  python ntp_server.py --ntp-port 1123 --http-port 8081   # 测试用高位端口
  python ntp_server.py --test          # 自动用高位端口测试（无需管理员）
"""

# ======================================================================
# 【给新手的阅读导览】先把这一整段读完，再往下看代码会轻松很多
# ======================================================================
# 这个文件是整个程序的"总指挥"，也是程序启动的第一个入口。
#
# 一句话说明这个软件在做什么：
#   它把这台电脑变成一台"报时钟"。局域网里别的设备来问"现在几点"，它就按
#   统一格式把时间答回去；同时它自己会定时去互联网上的标准钟对表，保证报
#   出去的时间是准的。另外它还带一个网页后台，用浏览器就能看状态、改设置。
#
# 程序不是一整块，而是"总指挥 + 一堆分工不同的小文件"：
#   · ntp_server.py（本文件）：开机准备、按顺序把各功能拉起来、关机收尾。
#   · config.py：读 config.ini 这个设置文件。
#   · ntp_udp.py：守在 123 号"门口"，回答设备发来的对时请求。
#   · upstream.py / holdover.py：定时去互联网对表；对不上时按上次的变化速度
#     先自己撑一会儿，不让报时中断。
#   · storage.py：把"谁来对过时、什么时候来的"记进数据库文件。
#   · web.py / webauth.py：网页后台和登录检查。
#   · alarm.py / report.py / adminops.py：出问题发提醒、出报表、改设置和备份。
#   · modbus / snmp / ptp / refclock / relay 等：给工业设备用的其它报时方式，
#     默认大多是关着的，入门阶段可以直接跳过。
#   这些文件里写的 `import ntp_server as ns`，意思是"回头找总指挥要东西"，
#   它们和本文件其实在**同一个程序里**运行，并不是另外开了几个服务。
#
# 开机后到底发生了什么（对应本文件最下面的 main 函数，从上往下一条条走）：
#   1. 看命令行有没有带特殊要求（比如 --test 测试模式、--stop 停掉旧程序）。
#   2. 读 config.ini，把设置放进一个大字典 cfg，后面每个文件都从它取值。
#   3. 把设置里写的相对路径换成完整路径，准备好放日志的文件夹。
#   4. 准备好日志，再做一次"启动前体检"：有没有管理员权限、文件夹能不能写、
#      端口有没有被别的程序占了、密码是不是太简单。不合格就停下并说明原因。
#   5. 检查电脑上是不是已经有一个本程序在跑，避免开两份互相抢端口。
#   6. 在日志里打印本机 IP 和面板网址，检查授权（没激活也照样开网页，
#      好让用户能打开网页去激活）。
#   7. 按固定顺序把后台"小帮手"一个个开起来：网页、写数据库、NTP 对时、
#      Modbus、告警、定时清理等。它们各自在后台循环干活，互不等待。
#   8. main 自己进入一个每秒醒一次的循环，作用只是"别让程序退出"。有人把
#      _running 开关拨成 False，循环就结束，接着收尾：把没写完的数据存盘、
#      关掉占用的端口、把被调过的系统时钟速度恢复正常。
#
# 看代码时先认三个"总开关"：
#   · cfg：所有设置的集合。想改端口、上游服务器、告警线，改的都是它。
#   · _running：程序还要不要继续跑。True 一直工作，改成 False 就开始收尾退出。
#   · _time_offset：本机钟比互联网标准钟差了多少秒。回答对时请求时，就是拿
#     本机时间加上这个差值（见下面的 served_now 函数）。
#
# 建议阅读顺序：本文件的 main → _start_services → start_ntp_service →
# ntp_udp.py 的应答部分 → upstream.py 的对表部分 → storage.py 的记账部分 →
# web.py 的网页部分。其余文件等真正用到时再看。
# ======================================================================

import re  # 导入 re 模块供手动测试的地址格式校验使用
import collections
import socket
import struct
import time
import threading
import sqlite3
import json
import os
import sys
import logging
import logging.handlers  # 导入日志处理器模块
import ipaddress  # 导入 ipaddress 模块供 IP 白名单/网段匹配使用
import argparse
import hashlib
import hmac
import secrets
import ctypes  # 导入 ctypes 模块供 Win32 API 调用使用
import ctypes.wintypes  # 必须显式导入：仅 import ctypes 不会加载 wintypes 子模块（生产环境 slew 失败根因）
import shutil  # 导入 shutil 模块供配置文件备份使用
import subprocess
import atexit
import signal
import queue  # 导入 queue 模块供数据库批量写入队列使用（高并发下批量 commit 降 fsync 开销）
from concurrent.futures import ThreadPoolExecutor, as_completed  # 导入线程池模块供上游并行采样使用（v1.2.7 新增）
import contextlib  # 导入 contextlib 供自定义 DB 连接上下文管理器使用（修复 Windows 文件锁泄漏）
import getpass  # 导入 getpass 模块供重启模式判定（SYSTEM/普通用户）使用
import tempfile
# 导入 zipfile 供「导出配置包 / 导入配置包 / 下载诊断包」三个功能使用。
# 修复（重要）：v1.2.13 及更早的交付包**缺这一行 import**，而 build_config_export_zip /
# build_config_import / build_diagnose_zip 三个函数共 8 处引用了 zipfile —— 结果面板上的
# 「导出配置」「导入配置」「下载诊断包」三个按钮全部抛 NameError、接口返回 500，
# 且因为这三个功能都没有单测覆盖、也没人复测过，缺陷从开发期一直带到现场交付包。
# 为什么 `py_compile` / 导入模块都查不出来：语法合法、导入期不执行 —— Python 只在
# 真正执行到那一行时才抛 NameError。此类缺陷现由 01_系统源码/tools/check_undefined.py 静态拦住
# （tests/test_static_checks.py 与发版关卡都会跑它，覆盖全部 .py）。
import zipfile  # 导入 zipfile 模块供配置包导出/导入与诊断包打包使用
from datetime import datetime, timezone, timedelta  # 从 datetime 模块导入指定对象
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # 从 http.server 模块导入指定对象
from urllib.parse import urlparse, parse_qs, unquote  # 从 urllib.parse 模块导入指定对象
import urllib.request  # 导入 urllib.request 模块供告警 Webhook 使用
from configparser import ConfigParser  # 从 configparser 模块导入指定对象
from defaults import PORT_DEFAULTS  # M3：端口/开关出厂默认的唯一真相源（与 install_service 共享）

# ======================================================================
# 模块别名守卫（P3 模块拆分的地基，改动前请先读完这段说明）
# ======================================================================
# 拆分后，被抽出的域模块（alarm.py 等）需要反向引用本模块里的东西（cfg、审计、机器码）。
# 它们写的是 `import ntp_server as ns`，而本文件有三种启动方式：
#   ① 被测试 import          -> 模块名 'ntp_server'，sys.modules 里已有，直接命中；
#   ② `python ntp_server.py` -> 模块名 '__main__'，sys.modules 里**没有** 'ntp_server'，
#   ③ 打包成 exe 后运行      -> 同上（PyInstaller 也以 __main__ 执行入口脚本）。
# ②③ 之下若不管，`import ntp_server` 会把本文件**再执行一遍**，于是进程里存在两份
# 互不相干的模块状态：alarm 写的是副本 A 的 _activated，主模块读的是副本 B 的 ——
# 症状是「某些功能偶发不生效」、配置改了没反应、统计对不上，且没有任何报错，
# 现场极难定位。下面两行把 '__main__' 挂到 'ntp_server' 名下，使三条路径拿到同一个
# 模块对象。谁删掉这两行，tests/test_module_layout.py 与 e2e 启动检查都会失败。
if "ntp_server" not in sys.modules:  # 说明本文件是以脚本/exe 方式直接运行的
    sys.modules["ntp_server"] = sys.modules["__main__"]  # 让其它模块 import 到同一个实例

# 域模块导入（必须在上面守卫之后：这些模块会在导入期反向 import ntp_server）
import alarm  # 告警域：触发/聚合/静默/远程通道（原 3150~3250 行区块）
import web  # Web 面板服务器（HTTP Handler + 路由表 + http_loop）
import winlog  # Windows 事件日志处理器域（_WindowsEventLogHandler / _init_windows_eventlog_handler）
import tamper  # 时钟防篡改监控域（双锚点检测外部改钟：reset_tamper_anchor / check_clock_tamper）
import config  # 配置加载域：load_config（从 config.ini 覆盖 DEFAULTS 并写入 ns.cfg）
import util_time  # M9：时间格式化单一真源（fmt_dt/fmt_stamp/fmt_iso 等，替代散落 strftime）
import instance  # 单实例保护与进程管理（端口/PID 检测、停止已有实例、信号与控制台关闭处理）
import webauth  # Web 面板认证与会话（口令哈希 / 登录锁定 / 会话 / TLS 证书 / 首次改密）
import licensing  # 机器指纹与授权（激活 / 试用期 / 运行中到期检测 / 到期前提醒）
import holdover  # Holdover 保持模式（上游全断时按估算漂移率外推授时）
import upstream  # 上游同步与时钟校正（DNS 解析 / NTP 采样 / 步进 / 速率微调）
import adminops  # 配置管理与运维（备份/保存/热加载/导入导出/日志查看/自重启脚本）
import report  # 运行报表 / 诊断包 / 手动测试 / 面板只读查询 API
import clients  # 受管客户端域：心跳注册 / 配置下发 / 远程升级 / 设备 ACL
import relay  # 转发域：relay（报文原样转发）+ relay2（应用层代查代答）
import storage  # 存储与审计域：后台 flush / 偏移历史 / 同步审计 / 过期清理
import modbus  # Modbus 域：TCP 时间转发服务（功能码 03 读保持寄存器）
import snmp  # SNMP 只读代理域：被网管/SCADA 纳管 + 告警 Trap 上报（v1.2.15 新增）
import refclock  # 参考源域：Stratum-1 直接授时（GPS/北斗 NMEA 串口，v1.2.15 新增）
import ptp  # PTP 域：IEEE 1588v2 软件时间戳主时钟（v1.2.15 新增）
import redundancy  # 冗余域：双机对端健康互检 + 告警（v1.4.0 新增）
import syslog_fwd  # Syslog 转发域：日志集中留存（等保/审计刚需，v1.2.15 新增）
import ntp_udp  # NTP 授时域：UDP 协议响应 / 对称密钥认证 / 设备 ACL / worker 池
import netdisc  # 网络发现域：ARP 邻居表 IP→MAC（面板客户端表显示 MAC 地址）

# 脚本所在目录（用于 SYSTEM 账户运行时解析相对路径）
# PyInstaller 打包后 sys.frozen=True，需用 sys.executable 的目录
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)  # 程序根目录，打包后取 sys.executable 所在目录
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))  # 程序根目录，打包后取 sys.executable 所在目录


# 当前版本号（用于面板展示 / 授权判断 / 版本校验）
# 注意：正式发布请通过 01_系统源码/build_release.py 自动递增（它会同步改写本常量与 version.txt），
# 不要手工只改一处 —— 历史上曾出现 version.txt / 源码 VERSION / release 目录名 /
# release_notes 标题四处互相打架（分别停留在 1.2.8 / 1.2.8 / 1.2.9 / v1.2.8）的情况。
VERSION = "2.0.4"  # 产品版本号（构建时由 build_release.py 自动递增，勿手动修改；勿在注释里写具体版本号，否则会过期）

# 授权总开关（硬编码，不允许通过 config.ini 关闭）
# 命令行参数 --test / --no-license-check 仅用于开发调试
LICENSE_REQUIRED = True  # 授权总开关（硬编码 True，防止通过配置文件绕过）

# ======================================================================
# 默认配置（可被 config.ini / 命令行覆盖）
# ======================================================================
# 给新手：下面这张很长的大表，就是本程序的"出厂默认设置"。
# 每一项长这样： "设置名": 值。左边是名字，右边是默认值，例如
# "ntp_port": 123 表示对时服务默认守在 123 号端口，"http_port": 18080
# 表示网页面板默认开在 18080 端口。
# 启动时先把整张表复制到 cfg 里，再用 config.ini 中用户改过的值盖上去；
# 用户没写的项继续用这里的默认值。命令行带的 --ntp-port 之类参数优先级
# 最高，最后再盖一次。所以"改设置"本质是改 cfg 这一张大表。
# 先挑 ntp_port、http_port、upstream_servers、log_dir 这几项看就够了，
# 每一项旁边基本都有中文说明，其余等用到时再查。
DEFAULTS = {  # 默认配置字典，可被 config.ini 和命令行参数覆盖
    # ---- 服务器网络配置 ----
    "ntp_port": PORT_DEFAULTS["ntp_port"],             # NTP 服务监听端口（RFC 5905 标准，需管理员权限绑定）
    "http_port": PORT_DEFAULTS["http_port"],          # Web 监控面板端口
    "bind_addr": "0.0.0.0",      # 绑定地址，0.0.0.0 表示监听所有网卡（局域网可访问）
    # ---- 时钟源配置 ----
    "clock_source": "upstream",  # 时钟源：local=本机时钟直出（不校准）/ upstream=上游 NTP 校准后输出
    # ---- 上游 NTP 同步配置 ----
    "upstream_servers": "cn.ntp.org.cn, ntp.aliyun.com, ntp.tencent.com, time.windows.com",
    # 中国大陆部署推荐顺序：国家授时中心官方 → 阿里云 NTP → 腾讯 NTP → 微软兜底
    # 海外部署建议替换为：time.google.com, time.windows.com, time.cloudflare.com, pool.ntp.org
    # 注：pool.ntp.org 在中国大陆访问不稳定，默认列表里已移除
    "sync_interval": 900,        # 上游同步间隔（秒），默认 15 分钟
    "sync_samples": 4,           # 每次向上游服务器连续采样次数（>=3，中位数滤波）
    "sync_timeout": 3.0,         # 单次 UDP 查询超时（秒）
    # 偏差阈值语义（v1.2.5 修正，历史缺陷说明见 _filter_samples 注释）：
    #   max_reject_offset —— 【硬过滤】仅用于丢弃明显荒谬的测量值（如服务器返回 1900 年）。
    #                        必须远大于本机可能的真实漂移，否则会形成"偏差大→被丢弃→永远校不上"的死锁。
    #                        默认 86400 秒（24 小时）；设为 0 表示不限制。
    #   max_accept_offset —— 【软告警】偏差超过此值仅上报告警并在面板提示，不再丢弃测量。
    #                        保留该项是为了兼容存量 config.ini（旧版本语义为"超过即丢弃"）。
    "max_reject_offset": 86400.0,  # 最大拒绝偏差（秒）：超过则判定为荒谬值丢弃；0=不限制
    "max_accept_offset": 1.0,    # 可接受偏差（秒）：超过仅告警，不再丢弃该次测量
    "clock_step_threshold": 0.5, # 本机偏移超过此值（秒）则步进校正系统时钟
    # ---- 时钟微调（slew）配置：对小于步进阈值的偏差平滑磨平，避免时间跳变 ----
    "clock_slew_enabled": True,  # 是否启用 slew 微调（SetSystemTimeAdjustment 调时钟速率）
    "clock_slew_max_ppm": 200,   # 微调最大速率（ppm），越大收敛越快、对运行中应用影响越大
    "alarm_offset_step_after": 0, # 连续 N 轮偏移超告警阈值则强制步进校正（0=禁用，仅微调）
    # ---- Holdover 保持模式：上游全断时按估算漂移率外推授时 ----
    "holdover_enabled": True,    # 是否启用 holdover（上游全断保持模式）
    "holdover_max_hours": 8,     # holdover 最长保持小时数，超时标记精度失效并告警
    # ---- 可观测性与面板安全 ----
    "metrics_enabled": True,     # 是否开放 /metrics（Prometheus 指标接口）
    "http_tls_enabled": True,    # 面板是否启用 HTTPS（自签证书，首启自动生成）；默认开启，避免管理口令明文传输
    "http_tls_cert": "",         # 自定义证书路径（空=自动生成自签证书）
    "http_tls_key": "",          # 自定义私钥路径（空=与证书配套自动生成）
    # ---- NTP 协议配置 ----
    "stratum": 3,                # 对外宣称的 NTP 层级（1=主时钟，2~15=从时钟，16=未同步）
    "client_timeout": 900,       # 客户端超过此秒数无请求则标记为离线（默认 15 分钟，界面可配置）
    # ---- 存储配置 ----
    "log_dir": "logs",           # 日志目录（文本日志 + SQLite 数据库）
    "db_path": "logs/ntp_stats.db",  # SQLite 数据库路径（结构化请求日志）
    "max_log_rows": 100000,      # 数据库最多保留的请求记录数（超出自动删除最旧记录）
    "log_retention_days": 30,    # 日志保留天数（超期自动清理，0=永不清理）
    # ---- 应用日志配置 ----
    "log_level": "INFO",         # 日志级别：DEBUG/INFO/WARNING/ERROR/CRITICAL
    "log_max_size_mb": 10,       # 单个日志文件最大大小（MB），超过自动轮转
    "log_max_files": 5,          # 保留的日志文件数量（含当前文件）
    "log_eventlog": True,        # Windows 服务模式下是否同时写入系统 EventLog
    # ---- 监控告警配置 ----
    "alarm_sync_fail_threshold": 3,   # 连续上游同步失败 N 次后触发告警（0=禁用）
    "alarm_offset_threshold_ms": 100, # 本机与上游偏差超过该毫秒数触发告警（0=禁用）
    "alarm_webhook": "",              # 告警 Webhook URL（空=不调用）
    "alarm_file": "logs/alarm.log",   # 告警文件路径（空=不写文件）
    # ---- 告警通道模板化：auto=按 URL 自动识别（企微/钉钉/通用 webhook），smtp=邮件 ----
    "alarm_channel": "auto",          # 告警通道：auto / wecom / dingtalk / webhook / smtp
    "alarm_dedup_minutes": 10,        # 同类告警去抖窗口（分钟，0=不去抖每次都发）
    "alarm_drift_ppm": 20,            # 本地时钟漂移率超此绝对值(ppm)时告警，0=关闭漂移率告警（普通 PC 晶振典型 ±20ppm）
    "alarm_smtp_host": "",            # SMTP 服务器地址
    "alarm_smtp_port": 465,           # SMTP 端口（465=SSL，587=STARTTLS，25=明文）
    "alarm_smtp_user": "",            # SMTP 登录用户名（通常即发件邮箱）
    "alarm_smtp_password": "",        # SMTP 登录密码/授权码
    "alarm_smtp_to": "",              # 告警收件人（多个用逗号分隔）
    "alarm_smtp_tls": True,           # SMTP 是否使用 SSL/TLS（465=true，587/25=false）
    # ---- SNMP 只读代理 + 告警 Trap 上报（v1.2.15 新增；默认关闭，升级后行为不变）----
    # 工业现场的时间服务器普遍要进 SCADA / 组态软件 / 网管平台，SNMP 是准入门槛。
    # 具体键值见本字典末尾「v1.2.15 新增能力组的默认值」区块（集中一处，避免同名键分散两处）。
    # ---- Web 面板登录验证 ----
    "admin_user": "admin",       # 面板登录用户名
    "admin_password": "",        # 面板登录密码（明文存储于 config.ini，启动后自动转为 SHA256 哈希）
    "admin_pw_force_change": False,  # 首次部署随机口令后强制改密（H5：消除出厂共享默认口令）
    "session_timeout": 43200,    # 会话超时秒数（默认 43200 = 12 小时）
    "trusted_ips": "",          # Web 面板信任 IP 白名单（逗号分隔，支持 CIDR；留空=不启用白名单，允许所有来源）
    "login_max_fail": 5,        # 同一 IP 登录失败次数上限（0=不限制）
    "login_lockout_seconds": 300,  # 登录失败超限后锁定秒数（默认 5 分钟）
    # ---- 单点登录（OIDC / OAuth2 标准协议，Web 管理面板）----
    # 启用后登录页出现「单点登录」入口，跳转到统一认证平台完成认证再回到面板；
    # 本地账号密码登录始终保留（内置管理员/超级管理员恢复通道不受影响）。
    "sso_enabled": False,                      # 单点登录总开关（默认关闭）
    "sso_display_name": "统一身份认证",         # 登录页按钮显示的名称（如 企业SSO）
    "sso_issuer": "",                          # IdP 签发者地址（如 https://id.example.com/realms/corp）
    "sso_client_id": "",                       # 在 IdP 注册的客户端 ID
    "sso_client_secret": "",                   # 客户端密钥（公开客户端/纯 PKCE 可留空）
    "sso_scopes": "openid profile email",      # 请求的 scope（必须包含 openid）
    "sso_username_claim": "preferred_username",  # 取面板用户名的 ID Token 声明名
    "sso_auto_create": True,                    # 首次登录自动创建面板账号（默认只读角色）
    "sso_default_role": "viewer",              # 自动创建账号的默认角色 viewer/operator/admin
    "sso_redirect_uri": "",                     # 回调地址（留空=按访问面板的地址自动生成）
    "sso_authorization_endpoint": "",           # 授权端点（留空=从 issuer 自动发现）
    "sso_token_endpoint": "",                   # 令牌端点（留空=从 issuer 自动发现）
    "sso_jwks_uri": "",                         # 公钥集地址（留空=从 issuer 自动发现）
    "ntp_rate_limit": 0,        # 单个 NTP 客户端每秒最大请求数（0=不限）
    "ntp_rate_window": 1.0,     # NTP 请求速率计算窗口（秒）
    "ntp_workers": 1,           # NTP 处理 worker 线程数（v1.2.7 新增；1=单线程与原行为一致，>1=多线程并发处理 UDP 包）
    # ---- NTP 服务设备访问控制（v1.2.12 新增）----
    # 现场并非每台设备都装了客户端：PLC、相机、HMI、未装客户端的 PC 只是单纯来取时间。
    # 对这类"纯授时设备"，能做的管理动作只有"允许/拒绝它取时间"。名单存在数据库
    # clients 表的 acl 字段（per-IP，可从面板逐台设置），本项只是总模式开关。
    # 注意与 trusted_ips 的区别：那个只保护 Web 面板，对 NTP 服务毫无作用。
    # 默认 off（不限制）：避免升级后突然拒绝现场已有设备取时间。
    "ntp_acl_mode": "off",      # off=不限制 / deny=黑名单（名单内设备不予授时）/ allow=白名单（仅名单内设备可授时）
    # ---- NTP 对称密钥认证（RFC 5905，MD5 MAC，防时间源伪造）----
    "ntp_auth_enabled": False,  # 是否启用对称密钥认证（默认关闭，保持向后兼容）
    "ntp_auth_mode": "optional", # optional=认证客户端签名校验、未认证客户端照常服务；required=仅服务认证客户端
    "ntp_auth_keys": "",        # 密钥列表，格式 "1:secret1, 2:secret2"（Key ID:密钥，逗号分隔）
    # ---- NTP 转发代理（形态一：UDP 报文原样转发，默认关闭）----
    "relay_enabled": False,     # 是否启用转发代理（下位机 → 本机 → 目标 NTP 服务器）
    "relay_listen_port": 1124,  # 转发代理监听端口（下位机指向 本机IP:该端口）
    "relay_target": "",         # 目标 NTP 服务器（host[:port]，空=不启动）
    # ---- NTP 应用层代理（形态二：本机作为客户端查询目标，以目标时钟应答下游）----
    "relay2_enabled": False,    # 是否启用应用层代理（默认关闭）
    "relay2_listen_port": 1125, # 应用层代理监听端口（下位机指向 本机IP:该端口）
    "relay2_target": "",        # 目标 NTP 服务器（host[:port]，空=不启动）
    "relay2_timeout": 3.0,      # 查询目标的超时时间（秒）
    "relay_timeout": 3.0,       # 单次转发等待目标响应的超时（秒）
    # ---- 时钟防篡改监控 ----
    "tamper_check_enabled": True,   # 是否监控外部手动修改系统时钟
    "tamper_threshold_s": 2.0,      # 判定篡改的偏差阈值（秒）
    # ---- 显示时区与夏令时（作用于 Modbus 寄存器时间等本地时间显示；NTP 协议本身为 UTC，不受影响）----
    "display_tz_offset": 8.0,       # 显示时区偏移（小时，默认 +8 中国北京时间）
    "display_dst": False,           # 夏令时开关（中国无夏令时，默认关闭；启用时 +1 小时）
    # ---- 授权验证（机器码 + 授权码，网页激活；授权总开关见顶部 LICENSE_REQUIRED 常量）----
    "activation_file": "activation.dat",  # 激活信息存储路径（JSON 格式，激活成功后自动生成）
    # ---- Modbus TCP 时间转发 ----
    "modbus_enabled": PORT_DEFAULTS["modbus_enabled"],     # 是否启用 Modbus TCP 时间转发服务（默认关闭，需在面板/配置里手动开启）
    "modbus_port": PORT_DEFAULTS["modbus_port"],         # Modbus TCP 监听端口（默认 5020，避开 1024 以下特权端口，无需管理员即可监听）
    "modbus_unit_id": PORT_DEFAULTS["modbus_unit_id"],         # 从站地址（Unit ID，报文中的单元标识；Modbus 约定默认 1）
    "modbus_base_addr": PORT_DEFAULTS["modbus_base_addr"],       # 保持寄存器起始地址（40001 对应偏移 0）
    "modbus_max_connections": 32,   # Modbus TCP 最大并发连接总数（0=不限）
    "modbus_max_conn_per_ip": 4,      # 单个 IP 最大并发连接数（0=不限）
    "modbus_rate_limit": 60,          # 单个 IP 每秒最大请求数（0=不限）
    "modbus_rate_window": 1.0,        # 请求速率计算窗口（秒）
    # ---- 受管客户端集中管理（远程配置下发 + 版本升级）----
    # 背景：现场终端各自运行 NTPClient.exe，首次需人工部署；此后中心侧希望
    # 统一调整参数、统一升级版本，而不必逐台跑现场。本组配置即该能力的总开关。
    "client_mgmt_enabled": True,       # 是否启用客户端集中管理（关闭则拒绝一切心跳与升级包下载）
    "client_mgmt_psk": "",             # 预共享密钥（出厂为空；首次运行随机生成并持久化，留空=拒绝所有心跳；面板下载客户端时自动写入）
    "client_offline_seconds": 180,     # 超时未收到心跳即判为离线（秒）。默认 180：容忍客户端间隔 60 秒下连丢 2 次心跳
    "client_upgrade_dir": "升级包",    # 升级包目录（相对程序目录；管理员把新版 NTPClient.exe 放进去即可被识别）
    "client_heartbeat_interval": 60,   # 下发给客户端的心跳间隔（秒）。仅作策略下发，客户端本地未配置时采用
    "topology_refresh_seconds": 60,    # 网络结构面板自动刷新间隔（秒），v2.0.0 起默认 60 秒
    "client_center_address": "",       # 下载客户端包时写入的中心地址；留空=自动取访问面板的地址/本机 IP

    # ==================================================================
    # v1.2.15 新增能力组的默认值
    # ------------------------------------------------------------------
    # 这些键既在 config.CONFIG_FIELDS（加载）/ CONFIG_SCHEMA（保存）里登记，
    # **也必须在这里给出默认值** —— 否则面板"配置编辑"页读到的是 null（空白输入框），
    # 而程序内部又各自用 ns.cfg.get(key, 兜底值) 运行，形成"界面所示 ≠ 实际所用"
    # 的隐性偏差：运维看到空值以为没配，实际跑的是代码里那个从未露面的兜底值。
    # ==================================================================
    # ---- [snmp] SNMP 只读代理 + 告警 Trap ----
    "snmp_enabled": False,            # 是否启用 SNMP 只读代理
    "snmp_port": 161,                 # SNMP 监听端口（标准 161）
    "snmp_community": "",             # v1/v2c 只读团体字（出厂为空；首次运行由 main 随机生成并持久化，杜绝硬编码 public）
    "snmp_sysname": "",               # sysName（空=取本机主机名）
    "snmp_v3_user": "",               # SNMPv3 只读用户名（空=不启用 v3；纯 noAuthNoPriv）
    "snmp_trap_enabled": False,       # 是否把告警以 Trap 上报网管
    "snmp_trap_target": "",           # Trap 接收方，"主机" 或 "主机:端口"（缺省 162）
    "snmp_trap_community": "",        # Trap 团体字（出厂为空；避免硬编码 public）
    # ---- [refclock] Stratum-1 参考源（GNSS NMEA 串口）----
    "refclock_enabled": False,        # 是否启用参考源直接授时（启用后本机成为 Stratum-1）
    "refclock_type": "nmea",          # 参考源类型：nmea（串口 NMEA 语句）
    "refclock_port": "",              # 串口名（如 COM3；空=不启动）
    "refclock_baud": 9600,            # 串口波特率（GNSS 模块常见 9600 / 38400 / 115200）
    "refclock_pps": False,            # 是否启用 PPS 秒脉冲（Windows 无内核 PPS，仅软件时间戳）
    "refclock_max_age_s": 5.0,        # 参考时间最大允许年龄（秒），超龄视为无参考
    "refclock_min_sats": 0,           # 最少卫星数（0=不检查；GGA 语句提供）
    # ---- [ptp] IEEE 1588v2 软件时间戳主时钟 ----
    "ptp_enabled": False,             # 是否启用 PTP 主时钟（UDP 319/320）
    "ptp_domain": 0,                  # PTP 域号（0=默认域）
    "ptp_priority1": 128,             # BMCA 优先级 1（越小越优先）
    "ptp_priority2": 128,             # BMCA 优先级 2（越小越优先）
    "ptp_announce_interval_s": 1.0,   # Announce 报文发送间隔（秒）
    "ptp_sync_interval_s": 1.0,       # Sync 报文发送间隔（秒）
    "ptp_multicast_addr": "224.0.1.129",  # PTP 默认多播组（1588 标准）
    # ---- [syslog] 集中日志转发 ----
    "syslog_enabled": False,          # 是否启用 Syslog 转发
    "syslog_server": "",              # Syslog 服务器 "主机:端口"（缺省端口 514）
    "syslog_proto": "udp",            # 传输协议：udp / tcp（TCP 用 RFC 6587 八位组计数）
    "syslog_format": "rfc5424",       # 报文格式：rfc5424 / rfc3164
    "syslog_facility": 23,            # Facility（23 = local7，工业设备常用）
    "syslog_min_level": "INFO",       # 最低转发级别：DEBUG/INFO/WARNING/ERROR/CRITICAL
    "syslog_appname": "win-ntp-server",  # APP-NAME 字段
    # ---- [report] 运行报表定时推送 ----
    "report_push_enabled": False,     # 是否启用定时推送（默认关闭）
    "report_push_channel": "inherit", # 推送通道：inherit（沿用告警）/ smtp / webhook / wecom / dingtalk
    "report_push_period": "daily",    # 报表周期：daily（日报）/ weekly（周报）/ monthly（月报）
    "report_push_time": "08:30",      # 推送时刻 HH:MM（本地时间）
    "report_push_weekday": 1,         # 周报的星期（1=周一 … 7=周日，仅 weekly 有效）
    "report_push_interval_min": 0,    # >0 时改按分钟间隔推送（优先于 period+time；0=不用）
    "report_push_webhook": "",        # 报表专用 Webhook（空=沿用 alarm_webhook）
    "report_retry_min": 15,           # 推送失败后的重试间隔（分钟）
    "report_smtp_host": "",           # 报表专用 SMTP（空=整组沿用 alarm_smtp_*）
    "report_smtp_port": 465,          # 报表专用 SMTP 端口
    "report_smtp_user": "",           # 报表专用 SMTP 用户名
    "report_smtp_password": "",       # 报表专用 SMTP 密码/授权码（面板不回显）
    "report_smtp_to": "",             # 报表收件人（多个用逗号分隔）
    "report_smtp_tls": True,          # 报表 SMTP 是否 SSL（465=true，587/25=false）
    # ---- IPv6 与多播授时（P2-11）----
    # 改成这些项需要重启（监听 socket 只在启动时创建一次）。
    "ntp_ipv6_enabled": False,        # 是否额外监听 IPv6（默认关闭，升级后行为不变）
    "ntp_ipv6_addr": "::",            # IPv6 绑定地址（:: = 全部）
    "ntp_ipv6_only": False,           # 是否只收 IPv6（False=同时收 IPv4-mapped，来源地址会被归一）
    "ntp_multicast_enabled": False,   # 是否加入 NTP 多播组（组地址见下一项）
    "ntp_multicast_addr": "",         # 多播组地址（空=按 IPv6 开关取 224.0.1.1 或 ff15::101）
    "ntp_multicast_iface": "",        # 多播网卡（IPv4 填网卡 IP；IPv6 填网卡索引；空=系统选路）
    "ntp_multicast_send_enabled": False,  # 是否周期性主动播发 mode=5 报文（供免配置设备跟随）
    "ntp_multicast_interval_s": 8.0,  # 主动播发间隔（秒，下限 8s）
    # ---- 双机冗余对端健康互检（v1.4.0）----
    # 两套系统各配一份：本机周期探测对端，对端故障/恢复告警，双机均失联时高级别告警。
    # 运行模式：standalone=单机运行 / active_active=双活互检 / hot_standby=热备（主备角色）
    # 默认空串 = 未配置，运行时按 redundancy_enabled 推导（兼容 1.4.0 已部署的配置）
    "redundancy_mode": "",
    "redundancy_role": "primary",     # 本机角色（仅 hot_standby 生效）：primary=主 / secondary=备
    "redundancy_enabled": False,      # 是否启用冗余互检（默认关闭，升级后行为不变）
    "redundancy_peers": "",           # 对端服务器地址列表（逗号分隔，host[:port]，如 192.168.1.11）
    "redundancy_check_interval": 30,  # 互检周期（秒）
    "redundancy_fail_threshold": 3,   # 连续失败 N 次触发「冗余对端不可达」告警
    "redundancy_alarm_on_fail": True, # 对端故障是否触发告警
    # ---- 下面三项原来是写死在代码里的常量，改成可在面板调整（旧部署不配也保持原值）----
    "redundancy_offset_threshold": 0.5,    # 与对端时钟偏差超过多少秒就告警
    "redundancy_witness_max_age": 900.0,   # 上游见证有效期（秒）：多久内对过表才算数
    "redundancy_rto_target_ms": 120000.0,  # 切换耗时目标（毫秒），超过就告警
    "alarm_infra_repeat_seconds": 60.0,   # 同类基础设施故障的最短重复提醒间隔（秒）
    "redundancy_reject_new_clients": False,  # 时间不可信时是否拒绝从未见过的新客户端
    # ---- 集群增强：全部默认关闭，现场按需开启（不开启时行为与旧版完全一致）----
    "redundancy_quorum_witnesses": "",   # 第三方见证地址（逗号分隔），参与仲裁投票
    "redundancy_vip_enabled": False,     # 是否启用对外 VIP 漂移（需管理员权限）
    "redundancy_vip_address": "",        # 漂移的 IPv4 地址
    "redundancy_vip_interface": "",      # 绑定到的网卡名（netsh 里的接口名）
    "redundancy_fencing_enabled": False, # 疑似双主时备机是否自我隔离
    "redundancy_replica_enabled": False, # 是否允许跨机同步数据导入
    "redundancy_replica_key": "",        # 跨机同步共享密钥（两边必须一致）
    "redundancy_availability_target": 99.9,  # 可用性验收目标（百分比）
    "redundancy_replica_peer_url": "",  # 对端 /api/replica/export 地址（自动比对用）
    "redundancy_replica_auto": False,   # 是否后台周期拉取对端并比对配置漂移
    "ptp_bmca_yield_enabled": False,    # BMCA 判本机非最佳主钟时是否自动停发让贤
}

# NTP 协议常量（参考 RFC 5905）
NTP_EPOCH = 2208988800  # NTP 纪元偏移：1900-01-01 与 1970-01-01 之间的秒数差
LI_NO_WARNING = 0       # Leap Indicator：0=无告警（时钟正常）
# VN 固件/协议版本号（内置常量，不随主版本号变化）
VN_VERSION = 4          # NTP 版本号：4（当前主流版本）
# 运行模式常量：NTP 服务端模式（=1）
MODE_SERVER = 4         # NTP 模式：4=服务器（响应客户端请求）
# 运行模式常量：NTP 客户端模式（=2，仅同步本机时钟不对外服务）
MODE_CLIENT = 3        # NTP 模式：3=客户端（发送请求）
# 默认参考源 ID（stratum 0 时用，比如 'GPS' / 'PPS'）
REF_ID = struct.unpack("!I", b"LOCL")[0]  # 参考源标识："LOCL"（本地时钟）

# ======================================================================
# 全局运行态（受线程锁保护，多线程安全访问）
# ======================================================================
_running = True              # 主循环运行标志，设为 False 触发优雅退出
_offset_lock = threading.Lock()    # 保护 _time_offset 的读写锁
_sync_state_lock = threading.Lock()  # 保护同步态共享全局（_last_sync/_synced/_upstream/_upstream_statuses 等）的读改写，消除手动校时（HTTP 线程）与 sync_loop（同步线程）间的竞争
# 本机相对上游 NTP 的当前时间偏移（秒，正值=本机慢；见 upstream.sync_once 的符号定义）
_time_offset = 0.0          # 本机相对上游 NTP 的秒级偏移（带符号，正值=本机慢，负值=本机快）
# 上次成功同步上游的 Unix 时间戳（time.time() 返回值）
_last_sync = 0.0            # 上次成功同步上游的 Unix 时间戳
# 上次同步尝试的 Unix 时间戳（无论成败）
_last_sync_attempt = 0.0    # 上次同步尝试的 Unix 时间戳（无论成败，用于"上次同步"展示）
# 上次同步尝试的结果（True=成功，False=全部上游失败）
_last_sync_ok = False       # 上次同步尝试的结果（True=成功，False=失败）
# 是否正在执行一次同步（用于面板状态展示）
_syncing = False            # 当前是否正在执行一轮上游同步（面板据此显示"同步中…"）
# 下次同步计划时刻（Unix 时间戳）
_next_sync_at = 0.0         # 下一轮同步的预计开始时刻（Unix 时间戳，0=尚未确定）
# 说明：倒计时基准必须由同步线程在一轮"结束、进入休眠前"写入（= 当前时刻 + 间隔）。
# 早期实现用"上一轮开始时刻 + 间隔"推算，未计入单轮查询本身的耗时；当某个上游不可达、
# 单轮要等多次超时时，倒计时会被提前吃完，面板便长时间停留在"同步中…"（已复现的真实缺陷）。
_synced = False             # 是否已成功同步过上游 NTP 服务器
# 当前选中的上游 NTP 服务器名称（用于面板展示 + metrics）
_upstream = ""              # 当前同步的上游服务器名称（如 "cn.ntp.org.cn"）
_upstream_statuses = {}     # 每个上游服务器的探测状态 {host: {ok, offset_ms, delay_ms, last_seen, selected}}}
# 强制指定上游主机列表（手动触发同步时用，覆盖 config.ini 配置）
_force_sync_hosts = set()   # 需「立即请求」的上游集合（面板右键写入，sync_loop 消费后清空）
# 强制同步事件（外部 API 触发，sync_loop 据此立即跑一轮）
_force_sync_event = threading.Event()  # 唤醒 sync_loop 提前进入下一轮，使立即请求秒级生效
# 连续同步失败次数（面板状态展示 + 触发告警）
_sync_fail_count = 0        # 连续同步失败轮数（成功时清零，用于面板告警）
_leap_indicator = 0         # 上游闰秒告警指示（0=无告警，1=正闰秒，2=负闰秒，3=告警未同步）
# 上次成功同步的根延迟（毫秒，NTP 协议字段，供面板/metrics）
_root_delay = 0.0           # 到主参考源的近似总往返延迟（秒）
# 上次成功同步的根离散度（毫秒，NTP 协议字段）
_root_dispersion = 0.0      # 相对于主参考源的最大误差（秒）
# 当前上游的参考源标识（NTP 协议 ref_id 字段，4 字符，比如 'ALKY' / 'GPS'）
_ref_id = ""                # 上游参考源标识（如 "GPS "/"PPS "/"LOCL"）
# 同步警告计数（闰秒/异常等非致命警告，面板展示）
_sync_warn_count = 0        # 上游同步警告计数（偏移过大/KOD/闰秒等）
# 服务启动的墙上时间戳（time.time()，用于计算运行时长）
_start_time = time.time()       # 进程启动时间（墙上时钟，用于日志展示）
# 服务启动的单调时钟时间戳（time.monotonic()，不受系统时间回拨影响）
_start_mono = time.monotonic()   # 单调时钟启动值，用于计算 uptime（不受系统校时影响）
# 连续偏移超阈值计数（用于面板告警偏移持续偏大）
_offset_over_count = 0      # 连续偏移超告警阈值的轮数（用于"连续 N 次超阈值自动步进"）
# ---- SQLite 批量写入队列（v1.2.7 新增，高并发下用队列 + 后台线程攒批 commit 降 fsync 次数）----
_DB_QUEUE_MAX = 4096         # 队列最大容量（4096 条足够覆盖突发流量；满了会直接同步写降级）
_db_queue: "queue.Queue[tuple]" = queue.Queue(maxsize=_DB_QUEUE_MAX)  # 批量写入队列


# 全局运行配置字典（启动时从 config.ini 加载，热重载时原地更新）
cfg = dict(DEFAULTS)        # 运行时配置（由 config.ini 覆盖，再由命令行参数覆盖）
# 实际加载的 config.ini 绝对路径（可能是 _DEFAULT_CONFIG_PATH 或自定义）
_config_path = None         # 当前加载的配置文件绝对路径
# config.ini 上次加载时的 mtime（文件监视线程据此判断是否热重载）
_config_mtime = 0           # 配置文件最后修改时间


# ======================================================================
# 工具函数
# ======================================================================
def unix_to_ntp(ts: float) -> bytes:
    """Unix 浮点秒 -> 8 字节 NTP 时间戳（大端：32 位秒 + 32 位分数）"""
    ntp = ts + NTP_EPOCH
    sec = int(ntp)
    frac = int((ntp - sec) * 2 ** 32)
    return struct.pack("!II", sec & 0xFFFFFFFF, frac & 0xFFFFFFFF)


# ----------------------------------------------------------------------
# 给新手：这是全程序最核心的一处"报时"逻辑。
# 设备来问"现在几点"，最终拿到的就是这个函数算出来的时间。
# 下面那个 if 把情况分成两种：
#   · 设置里选了"只用本机时钟"（clock_source=local）：直接把电脑当前时间
#     交出去，不去互联网对表，也不做任何修正。
#   · 其它情况（默认）：取电脑当前时间，再加上 _time_offset，也就是之前
#     对表求出的"本机慢了/快了多少秒"。比如慢 0.3 秒就补上 0.3 秒再报。
# 用 with _offset_lock 包一下，是因为差值由后台对表线程随时更新，加把
# "排队锁"能保证读到的是完整的一次结果，不会读到改到一半的数。
# ----------------------------------------------------------------------
def served_now() -> float:
    """返回对外授时的"当前时间"（Unix 浮点秒）。
    clock_source=upstream 时返回经上游校准的时间（本机时钟+偏移）；
    clock_source=local 时直接返回本机时钟（不加偏移）。
    """
    if cfg.get("clock_source", "upstream") == "local":
        return time.time()
    with _offset_lock:
        return time.time() + _time_offset


def served_local_dt() -> datetime:
    """返回配置显示时区下的当前时间（datetime，naive）。

    用途：Modbus 寄存器时间等"本地时间"展示。NTP 协议层始终使用 UTC
    （served_now 的 Unix 时戳无时区概念），本函数只影响显示层。

    换算：UTC 时间 + display_tz_offset（小时，默认 +8 中国）
          + display_dst（夏令时开启再 +1 小时，中国无夏令时默认关闭）。
    """
    offset_h = float(cfg.get("display_tz_offset", 8.0))  # 显示时区偏移（小时）
    if cfg.get("display_dst", False):
        offset_h += 1.0  # 夏令时额外 +1 小时
    utc_dt = datetime.fromtimestamp(served_now(), tz=timezone.utc)  # 当前 UTC 时间
    return (utc_dt + timedelta(hours=offset_h)).replace(tzinfo=None)  # 转显示时区


def get_offset() -> float:
    """获取当前相对上游 NTP 的时间偏移（秒），受读锁保护"""
    with _offset_lock:
        return _time_offset


# ======================================================================
# 跨域编排：服务启停（组合根职责，故留在主模块）
#   注：授权判定本身已抽出为 licensing.py；这里只剩「把 NTP / relay / Modbus /
#   告警四个域拉起或关掉」的装配动作 —— 属组合根，搬进任一域都会让它反向
#   依赖几乎全部域。连带结论：_ntp_started / _ntp_start_lock 也留在主模块。
# ======================================================================
# 授权签名密钥、授权码生成/校验、License 文件加解密统一由 license_crypto 提供，
# 保证 ntp_server.py 与 license_tool.py 两端完全一致。
# 注：这些符号虽在本模块内部零调用，但主模块需以 `ns.xxx` 形式对外暴露
# （授权流程与 tests/test_license.py 均按主模块属性访问），故保留此 import ——
# 移除会破坏授权公开 API（曾试删，test_license 5 项红）。
from license_crypto import (
    generate_auth_code,
    verify_auth_code,
    clean_code,
    load_license_file,
    decrypt_license,
)

# Web 面板页面：开发期是 frontend/*.html 真实文件，构建期由 tools/embed_frontend.py
# 生成 _frontend_gen.py 后在此导入。这样前端可用编辑器 / linter / 浏览器开发者工具
# 直接处理，而交付形态不变 —— 生成的模块与本源码一起被 PyInstaller 打进同一个 exe，
# 运行时依然零外部文件依赖。同步性由 tests/test_frontend_sync.py 强制校验。
from _frontend_gen import (
    ACTIVATION_HTML,
    LOGIN_HTML,
    CHANGE_PASSWORD_HTML,
    DASHBOARD_HTML,
    NTP_WINDOWS_SCRIPT,   # Windows 校时脚本（.bat，登录页右下角免登录下载）
    NTP_LINUX_SCRIPT,     # Linux 校时脚本（.sh）
    NTP_SETUP_GUIDE,      # 校时设置说明文档（.md）
)


_ntp_started = False       # NTP 服务线程是否已启动（确保仅启动一次）
# NTP 主循环启动锁（防止 start_ntp_server() 被并发调用导致重复启动）
_ntp_start_lock = threading.Lock()  # NTP 启动锁（防止多线程重复启动）


# ----------------------------------------------------------------------
# 给新手：授权通过后，由 _start_services 调用这里，把"报时"这一摊子拉起来。
# 它只做装配：开一个对表线程、开一个守 UDP 端口的线程，再按设置决定
# 要不要开两种转发。开头的 if _ntp_started 是防重复启动的保险 ——
# 同一份服务开两次会抢端口，所以已经开过就直接返回。
# ----------------------------------------------------------------------
def start_ntp_service():
    """激活后启动 NTP 和同步线程（仅启动一次）"""
    global _ntp_started
    with _ntp_start_lock:
        if _ntp_started:
            return
        _ntp_started = True  # NTP 服务是否已启动（防止重复启动）
    threading.Thread(target=sync_loop, daemon=True).start()  # 创建并启动线程
    threading.Thread(target=ntp_udp.ntp_server_loop, daemon=True).start()  # 创建并启动线程
    if cfg.get("relay_enabled", False):
        threading.Thread(target=relay.ntp_relay_loop, daemon=True).start()  # NTP 转发代理（形态一）
    if cfg.get("relay2_enabled", False):
        threading.Thread(target=relay.ntp_relay2_loop, daemon=True).start()  # NTP 应用层代理（形态二）
    logging.info("NTP 授时服务已启动（授权激活后）")


def stop_services_on_license_expiry():
    """当授权/试用期到期时停止 NTP、Modbus 服务，但保留 HTTP 面板用于激活。

    注意：不修改 _running 全局标志，仅关闭 NTP/Modbus 监听 socket，
    这样 HTTP 面板继续运行，用户激活授权后可重新启动 NTP/Modbus。
    """
    global _ntp_started  # 声明操作模块级全局变量（_activated/_in_grace 已随授权域搬迁，改按 licensing.xxx 访问）
    # 注意：relay / modbus / ntp_udp 三个域的 socket 都已随 P3 拆分搬进各自模块，
    # 关闭时一律直接操作模块属性（relay._relay_socket、modbus._modbus_server_socket、
    # ntp_udp._ntp_server_socket）；global 里不能出现点号名（`global a.b` 是语法错误），
    # 故此处只声明仍留在本模块的 _activated / _in_grace / _ntp_started。
# 是否已激活（True=已授权或试用期内，False=未激活或过期）
    licensing._activated = False  # 授权失效
# 是否在试用期宽限期内（True=还剩 X 小时试用期）
    licensing._in_grace = False  # 试用期结束
    # 关闭 NTP UDP 监听套接字（v4/v6 一并关闭，并停掉多播播发），让 ntp_server_loop 退出
    try:
        ntp_udp.close_ntp_sockets()  # 统一出口：v4/v6 两个 socket 都要关，漏关 v6 会留半开状态
    except Exception:
        pass
    # 关闭 Modbus TCP 监听套接字（如果存在），让 modbus_server_loop 退出
    try:
        if modbus._modbus_server_socket:
            modbus._modbus_server_socket.close()
    except Exception:
        pass
    # 关闭 NTP 转发代理 / 应用层代理监听套接字（如果存在），让对应代理循环退出
    for relay_sock in (relay._relay_socket, relay._relay2_socket):
        try:
            if relay_sock:
                relay_sock.close()
        except Exception:
            pass
    _ntp_started = False  # NTP 服务可重新启动标志
    modbus._modbus_started = False  # Modbus 服务可重新启动标志
    logging.error("授权/试用期已到期，NTP 与 Modbus 服务已停止，HTTP 面板仍可访问用于激活。")


# ======================================================================
# 同步主循环与跨域编排（上游采样 → holdover 进退 → 落库 → 告警）
#   注：Holdover 的漂移估算与外推策略本身已抽出为 holdover.py，
#   本段只剩「一轮同步怎么串起来」的编排逻辑（与 start_ntp_service 同理）。
# ======================================================================


def _build_upstream_status(server: str, res, diag: dict, ts: float, warn_offset: float) -> dict:  # 定义函数：统一构造上游状态字典
    """构造单个上游的状态字典（主面板 / 网络结构 / API 共用），并在偏差超告警阈值时记录日志。

    :param server: 上游地址（用于日志）
    :param res: upstream.query_upstream_samples 的返回值（None 表示本轮失败）
    :param diag: 同一次查询的诊断字典（含原因码、逐包明细）
    :param ts: 本轮时间戳
    :param warn_offset: 「可接受偏差」告警阈值（秒）。超过仅告警，不再丢弃测量（v1.2.5 语义修正）。
    """
    diag = diag or {}  # 容错：未提供诊断信息时按空字典处理
    ok = bool(res)  # 本轮是否成功
    status = {  # 组装状态字典
        "ok": ok,  # 是否成功
        "offset_ms": round(res["offset"] * 1000, 3) if res else None,  # 测得偏差（毫秒）
        "delay_ms": round(res["delay"] * 1000, 3) if res else None,  # 往返时延（毫秒）
        "stratum": res.get("stratum", 0) if res else None,  # 上游层级
        "last_seen": ts,  # 本轮时刻
        # ---- v1.2.5 新增：失败原因与诊断信息（历史版本仅显示"未响应"，掩盖了真实故障）----
        "reason": "ok" if ok else diag.get("reason"),  # 原因码
        "reason_text": "正常" if ok else diag.get("reason_text"),  # 原因中文说明
        "resolved_ip": diag.get("resolved_ip"),  # 解析到的 IP（便于确认 DNS 是否正常）
        "ok_count": diag.get("ok_count"),  # 有效样本数
        "total_count": diag.get("total_count"),  # 实发样本数
        "samples_detail": diag.get("samples_detail"),  # 逐包明细
        "over_accept": False,  # 偏差是否超过「可接受偏差」（仅告警，不丢弃）
    }
    if ok and warn_offset > 0 and abs(res["offset"]) > warn_offset:  # 偏差超告警阈值
        status["over_accept"] = True  # 标记偏差过大
        logging.warning("上游 %s 测得偏差 %+.3fs，超过「可接受偏差」%.3fs —— 已按严重偏差处理并校时，"
                        "请确认上游可信（历史版本会误判为失败）", server, res["offset"], warn_offset)
    return status  # 返回状态字典


# ----------------------------------------------------------------------
# 给新手：这是"对表"的常驻循环，由 start_ntp_service 开成后台线程。
# 每轮做四件事：按设置列出上游服务器 → 各问几次并挑出可信答案 →
# 把差值写进 _time_offset（报时要用）→ 按偏差大小决定要不要动系统时钟。
# 下面的 while _running 表示只要程序还在跑就一直循环，每轮结束按设置的
# 间隔（默认 15 分钟）睡一会儿；面板点"立即对表"会提前叫醒它。
# 关键分支：clock_source=local 时只记录状态、不改本机时钟；偏差特别离谱
# 的测量值直接丢掉，偏差稍大只是告警、不会丢（否则永远校不上）。
# ----------------------------------------------------------------------
def sync_loop():
    """上游 NTP 同步主循环：按 sync_interval 定期轮询上游服务器，更新 _time_offset 和同步状态。

    - 对每个上游服务器连续采样 sync_samples 次，经中位数滤波后选取最优结果。
    - 仅丢弃 abs(offset) > max_reject_offset 的荒谬值；偏差超过 max_accept_offset 只告警不丢弃。
      （v1.2.5 修正：历史版本用 max_accept_offset 硬剔除样本，导致时钟偏差 >1s 时永远无法校时）
    - 遇到 KOD 包则放弃该上游，记录警告。
    - 检测闰秒告警位（LI=1/2/3），记录到 _leap_indicator 与运行日志。
    - clock_source=upstream 时更新 _time_offset；=local 时仅记录状态，不校准本机时钟。
    - 偏移超过 clock_step_threshold 时调用 Windows SetSystemTime 步进校正。
    """
    global _time_offset, _last_sync, _synced, _upstream, _sync_fail_count
    global _offset_over_count  # 连续偏移超阈值轮数 —— 缺此声明会 UnboundLocalError 杀死同步线程（自 v1.2.13 潜伏，仅在告警阈值>0 且偏差越限时触发）
    global _leap_indicator, _root_delay, _root_dispersion, _ref_id, _sync_warn_count
    global _upstream_statuses, _last_sync_attempt, _last_sync_ok
    global _syncing, _next_sync_at  # 声明"同步中"标志与下一轮基准的模块级全局变量
    global _force_sync_hosts, _force_sync_event  # 声明"立即请求"相关模块级全局变量
    servers = [s.strip() for s in cfg["upstream_servers"].split(",") if s.strip()]
    use_upstream = cfg.get("clock_source", "upstream") == "upstream"
    samples = max(1, int(cfg.get("sync_samples", 4)))
    timeout = max(1.0, float(cfg.get("sync_timeout", 3.0)))
    # 偏差阈值（v1.2.5 语义修正）：
    #   max_reject —— 硬过滤，仅丢弃荒谬值（默认 24 小时），必须足够大以免形成"越需要校时越校不上"的死锁
    #   max_accept —— 软告警，偏差超过仅在面板提示并记日志，不再丢弃测量
    max_reject = float(cfg.get("max_reject_offset", 86400.0))  # 最大拒绝偏差（秒），0=不限制
    max_accept = max(0.0, float(cfg.get("max_accept_offset", 1.0)))  # 可接受偏差告警阈值（秒），0=不告警
    while _running:
        # ── 阶段 0：本轮开始 ──
        # 注意以下几点不可调整顺序：candidates 必须先清空（否则上轮残留会污染本轮择优）；
        # _syncing 必须先置 True（面板据此显示"同步中…"，滞后会让用户误以为卡死）。
        candidates = []
        now_ts = time.time()  # 当前时间戳
# 是否正在执行一次同步（用于面板状态展示）
        _syncing = True  # 标记"正在进行一轮上游同步"（面板据此显示"同步中…"）
        # 立即请求：面板「右键立即请求」写入的 host 优先做一次采样并刷新状态，然后清空集合
        # ── 阶段 1：处理「立即请求」的上游（面板右键触发，不等下一轮）──
        forced = list(_force_sync_hosts)  # 取出待立即请求的 host 列表（快照，避免迭代中修改）
        if forced:
            _force_sync_hosts.clear()  # 清空待请求集合（消费后清除）
            for srv in forced:
                f_diag = {}  # 该上游的诊断信息
                res = upstream.query_upstream_samples(srv, samples, timeout, max_reject, diag=f_diag)  # 立即采样
                now_f = time.time()  # 当前时间戳
                # 刷新该上游状态（与正常轮询同结构，面板无缝更新）
                with _sync_state_lock:
                    _upstream_statuses[srv] = _build_upstream_status(srv, res, f_diag, now_f, max_accept)
                logging.info("立即请求上游 %s：%s", srv,
                             "成功" if res else "失败（%s）" % f_diag.get("reason_text"))
        # ---- v1.2.7 并行采样：所有上游同时查询，总耗时 = max(各上游耗时) 而非 sum(串行累加) ----
        # 原来 for srv in servers 是串行查询，4 个上游 × 4 次采样 × 3s 超时 = 最坏 48 秒一轮；
        # 改成并行后最慢的那个上游多久一轮就多久（正常网络下 3~5 秒）。
        # 线程数限制：min(上游数, 8)，防止上游太多时线程爆炸（通常 2-4 个上游足够）。
        # query_upstream_samples 是线程安全的：只操作局部变量 + 写调用方传入的 diag 字典。
        # ── 阶段 2：并行采样全部上游（总耗时 = max(单个上游) 而非串行累加）──
        MAX_PARALLEL_WORKERS = min(len(servers) or 1, 8)  # 最多 8 个并行采样线程
        def _sample_with_diag(srv, _samples, _timeout, _max_reject):
            """在线程池里跑的采样函数：内部建独立 diag 字典，返回 (server, result, diag) 三元组。
            为什么每个线程自己建 diag 而不是主线程传一个进去：
              ThreadPoolExecutor.submit 时如果所有线程共享一个 diag dict，会有竞态（多个线程
              同时写 dict）。每个线程自己建局部变量 diag，返回给主线程后主线程串行写全局，
              这是最简单也最安全的做法。"""
            diag = {}  # 每个线程独立的诊断字典（局部变量，线程安全）
            res = upstream.query_upstream_samples(srv, _samples, _timeout, _max_reject, diag=diag)
            return srv, res, diag  # 主线程拿到三元组后串行写 _upstream_statuses（无竞态）
        # 用 with 自动管理线程池生命周期：所有 Future 完成后自动 shutdown
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_WORKERS) as executor:
            # 提交所有上游的采样任务，futures 是 Future 对象列表
            futures = [
                executor.submit(_sample_with_diag, srv, samples, timeout, max_reject)
                for srv in servers
            ]
            # as_completed：谁先完成先处理，不按顺序；超时/异常的也会返回（但里面是 None）
            for fut in as_completed(futures):
                try:
                    # 取结果：srv=上游名, res=采样结果(dict 或 None), s_diag=诊断字典
                    # future.result(timeout=...) 设一个比采样 timeout 多 5s 的余量，
                    # 防止某个线程因为 GIL 调度延迟被误判超时
                    srv, res, s_diag = fut.result(timeout=timeout + 5.0)
                except Exception as e:
                    # 某个上游采样线程崩了（极罕见：socket.error、DNS 彻底不可达等），
                    # 不应该让整个 sync_loop 崩溃，跳过这个上游继续处理其他的
                    logging.warning("并行采样线程异常（上游跳过）：%s", e)
                    continue  # 继续下一个 Future
                if res:  # 条件判断：采样成功（返回非 None）
                    candidates.append((srv, res))  # 加入候选列表（主线程写，无竞态）
                    with _sync_state_lock:
                        _upstream_statuses[srv] = _build_upstream_status(srv, res, s_diag, now_ts, max_accept)
                else:  # 采样失败（超时、KOD、荒谬值等）
                    # 历史版本此处只写 ok=False，面板统一显示"未响应"，掩盖了真实故障
                    logging.debug("上游 %s 本轮采样无效：%s", srv, s_diag.get("reason_text"))
                    with _sync_state_lock:
                        _upstream_statuses[srv] = _build_upstream_status(srv, None, s_diag, now_ts, max_accept)
        # 优先选择 delay 最小的可信上游
        # ── 阶段 3：从候选中择优，并记录本轮尝试时刻结果 ──
        best = None
        if candidates:
            candidates.sort(key=lambda x: x[1]["delay"])  # 按往返延迟升序
            best = candidates[0]
        # 记录本轮同步尝试的时间与成败（面板"上次同步状态/下次倒计时"数据源）
        with _sync_state_lock:
            _last_sync_attempt = now_ts  # 本轮尝试时刻
            _last_sync_ok = best is not None  # 本轮结果（有可用上游即成功）
        # ── 阶段 4a：本轮有可用上游 → 落偏移、落状态、处理闰秒 ──
        if best:
            srv, info = best
            for s in servers:  # 标记当前选中的上游
                if s in _upstream_statuses:
                    with _sync_state_lock:
                        _upstream_statuses[s]["selected"] = (s == srv)
            offset = info["offset"]
            delay = info["delay"]
# 连续同步失败次数（面板状态展示 + 触发告警）
            with _sync_state_lock:
                _sync_fail_count = 0  # 连续同步失败次数，用于面板告警
            # 故障闭环：本轮同步成功即代表"上游同步失败"的条件已解除。
            # clear_alarm 在无进行中告警时不发通知，故这里可以无脑调用。
            try:
                alarm.clear_alarm("上游同步失败", f"已与上游 {srv} 恢复同步")
            except Exception:
                pass
# 上次成功同步上游的 Unix 时间戳（time.time() 返回值）
            with _sync_state_lock:
                _last_sync = time.time()  # 上次成功同步上游的 Unix 时间戳
                _synced = True  # 是否至少成功同步过一次上游 NTP
            # 同步源切换告警（与上次成功同步的上游不同时触发 INFO 级别告警）
            # 场景：配置了多上游时，某一个挂了就自动切到备用；运维应该知道发生了切换
            # 注意：必须在赋值 _upstream 之前保存旧值，否则条件永远不成立
            if _upstream and _upstream != srv:
                try:
                    alarm.trigger_alarm("INFO", "同步源切换",
                                  f"当前上游从 {_upstream} 切换到 {srv}")
                except Exception:
                    pass  # 告警失败不阻塞同步主流程
# 当前选中的上游 NTP 服务器名称（用于面板展示 + metrics）
            with _sync_state_lock:
                _upstream = srv  # 当前正在使用的上游 NTP 服务器名称
                _leap_indicator = info.get("leap", 0)  # 闰秒告警位
                # 上次成功同步的根延迟（毫秒，NTP 协议字段，供面板/metrics）
                _root_delay = info.get("root_delay", 0.0)  # 根延迟
                # 上次成功同步的根离散度（毫秒，NTP 协议字段）
                _root_dispersion = info.get("root_dispersion", 0.0)  # 根离散度
                # 当前上游的参考源标识（NTP 协议 ref_id 字段，4 字符，比如 'ALKY' / 'GPS'）
                _ref_id = info.get("ref_id", "")  # 参考源标识
            if _leap_indicator == 1:
                _sync_warn_count += 1
                logging.warning("上游 %s 报告正闰秒（最后一分钟 61 秒），请留意时间跳变", srv)
            elif _leap_indicator == 2:
                _sync_warn_count += 1
                logging.warning("上游 %s 报告负闰秒（最后一分钟 59 秒），请留意时间跳变", srv)
            elif _leap_indicator == 3:
                _sync_warn_count += 1
                logging.warning("上游 %s 报告未同步告警（LI=3）", srv)
            logging.info(
                "已与上游 %s 同步，偏移=%+.3fs，往返延迟=%+.3fs，根延迟=%.3fs，根离散=%.3fs，样本=%d/%d",
                srv, offset, delay, _root_delay, _root_dispersion,
                info.get("samples", 1), samples,
            )
            if use_upstream:
                holdover._exit_holdover()  # 上游恢复，退出 holdover 保持模式（若曾进入）
                with _offset_lock:
# 本机相对上游 NTP 的当前时间偏移（秒，正值=本机慢；见 upstream.sync_once 的符号定义）
                    _time_offset = offset  # 本机相对上游 NTP 的时间偏移（秒）
                holdover._record_drift_sample(offset)  # 记录偏移样本，供 holdover 漂移率估算
                # 漂移率超阈值告警（每次成功同步后都检查；alarm_drift_ppm=0 时关闭）
                try:
                    _thr = float(cfg.get("alarm_drift_ppm", 0) or 0)
                    if _thr > 0:
                        _d = holdover.api_drift()
                        if _d["valid"] and abs(_d["drift_ppm"]) > _thr:
                            alarm.trigger_alarm(
                                "WARNING", "本地时钟漂移率超阈值",
                                f"当前漂移率 {_d['drift_ppm']:+.2f} ppm "
                                f"(阈值 ±{_thr} ppm, "
                                f"样本 {_d['samples_count']} 个, "
                                f"跨度 {_d['span_seconds']:.0f}s)"
                            )
                        elif _d["valid"]:
                            # 漂移率已回到阈值内：闭环"漂移率超阈值"告警（无进行中告警时不发）
                            alarm.clear_alarm(
                                "本地时钟漂移率超阈值",
                                f"当前漂移率 {_d['drift_ppm']:+.2f} ppm，已回到阈值 ±{_thr} ppm 内"
                            )
                except Exception:
                    pass  # 漂移率告警失败不阻塞同步主流程
                storage.record_offset_history(offset, info.get("delay", 0.0), srv)  # 写入偏差历史（趋势图数据源）
                # =====================================================================
                # 【大白话：时间校准为什么不能“一下子跳过去”】
                # 本机时间和标准时间之间会有个偏差 offset（单位：秒）。
                #
                # · 如果直接“把表拨到正确时间”——这叫「步进 / 跳变」——
                #   那一瞬间时间会突变。很多程序依赖“时间一直往前走、不回头”：
                #   数据库记录、日志时间、文件时间戳、定时任务、证书有效期……
                #   时间一跳，它们就可能错乱（比如证书突然被判“过期”、定时任务乱触发）。
                #   所以小偏差绝不跳。
                #
                # · 小偏差改用「平滑微调（slew）」：悄悄让电脑走得稍快或稍慢一点点，
                #   在几秒~几分钟内把偏差慢慢磨平。这段时间时钟始终是连续往前的，不会跳。
                #
                # · 只有当偏差很大（超过 clock_step_threshold）时，才不得不“步进”一次，
                #   因为偏差太大靠微调收敛太慢，而且大偏差本身通常是异常（如上游刚恢复）。
                #
                # · 偏差已经很小（≤5 毫秒）或你关闭了微调时，就停掉微调，让时钟恢复正常速度。
                # =====================================================================
                # 时钟校正策略：小偏差→平滑微调(slew，不跳变)；大偏差→步进(step，会跳变)；已收敛→停止微调
                if abs(offset) > cfg["clock_step_threshold"]:
                    # 偏移超过步进阈值：立即大步进校正（会有时间跳变）
                    upstream.slew_stop()  # 步进前先停止微调，避免速率叠加
                    if upstream.step_system_clock(offset):
                        logging.warning("已校正系统时钟，步进 %+.3fs", offset)
                        with _offset_lock:
# 本机相对上游 NTP 的当前时间偏移（秒，正值=本机慢；见 upstream.sync_once 的符号定义）
                            _time_offset = 0.0  # 本机相对上游 NTP 的时间偏移（秒）
                        tamper.reset_tamper_anchor()  # 合法校时后重锚防篡改基准
                elif cfg.get("clock_slew_enabled", True) and abs(offset) > 0.005:
                    # 小偏差（>5ms）：slew 微调平滑磨平，无时间跳变
                    upstream.slew_system_clock(offset)
                else:
                    # 偏差已收敛（≤5ms）或微调被禁用：停止微调恢复正常速率
                    upstream.slew_stop()
            else:
                # local 模式：仅记录同步状态，不校准本机时钟/不加偏移
                upstream.slew_stop()  # local 模式不应残留微调速率
                logging.debug("clock_source=local，不同步本机时钟（仅记录状态）")
        else:
            _sync_fail_count += 1
            # 上游全部失败：进入/维持 holdover 保持模式，按漂移率外推授时
            if cfg.get("holdover_enabled", True) and _synced:
                if not holdover._holdover:
                    with _offset_lock:
                        holdover._enter_holdover(_time_offset)  # 以最后已知偏移为基准进入保持
                else:
                    holdover._update_holdover_offset()  # 已在保持中：外推偏移并检查超时
            logging.warning("本轮上游同步全部失败（连续 %d 轮），%s",
                            _sync_fail_count,
                            "holdover 保持中" if holdover._holdover else "使用本机时钟（参考 LOCL）")
            threshold = int(cfg.get("alarm_sync_fail_threshold", 0))
            if threshold > 0 and _sync_fail_count >= threshold:
                alarm.trigger_alarm("ERROR", "上游同步失败",
                              f"连续 {_sync_fail_count} 轮上游 NTP 同步全部失败")
        # 偏差告警 + 连续超阈值自动步进策略
        # ── 阶段 5：偏差判定与时钟校正（步进 / 微调），并重置防篡改锚点 ──
        if _synced and use_upstream:
            offset_ms = abs(_time_offset) * 1000.0
            threshold_ms = int(cfg.get("alarm_offset_threshold_ms", 0))
            if threshold_ms > 0 and offset_ms > threshold_ms:
                _offset_over_count += 1  # 连续超阈值轮数 +1
                # slew 微调进行中时偏差告警降级为 INFO（微调正在收敛，属预期过程）
                alarm.trigger_alarm("WARNING", "时间偏差过大",
                              f"本机与上游时间偏差 {offset_ms:.1f} ms，超过阈值 {threshold_ms} ms"
                              f"{'（slew 微调收敛中）' if upstream._slew_active else ''}")
                # 连续 N 轮超阈值且微调无法收敛（如权限不足/VM 环境）→ 强制步进
                step_after = int(cfg.get("alarm_offset_step_after", 0))
                if step_after > 0 and _offset_over_count >= step_after and not upstream._slew_active:
                    logging.warning("偏移已连续 %d 轮超阈值且微调未生效，执行强制步进校正 %+.3fs",
                                    _offset_over_count, _time_offset)
                    if upstream.step_system_clock(_time_offset):
                        with _offset_lock:
                            _time_offset = 0.0  # 步进成功，偏移归零（global 已在函数头声明）
                        tamper.reset_tamper_anchor()  # 合法校时后重锚防篡改基准
# 连续偏移超阈值计数（用于面板告警偏移持续偏大）
                        _offset_over_count = 0  # 重置连续超阈值计数
            else:
# 连续偏移超阈值计数（用于面板告警偏移持续偏大）
                _offset_over_count = 0  # 偏差恢复正常，重置连续超阈值计数
                # 故障闭环：偏差回到阈值内即解除"时间偏差过大"
                try:
                    alarm.clear_alarm(
                        "时间偏差过大",
                        f"本机与上游偏差已回到 {offset_ms:.1f} ms（阈值 {threshold_ms} ms）内")
                except Exception:
                    pass
        # 本轮处理全部结束、即将进入休眠：清除"同步中"标志，并写入下一轮的预计开始时刻。
        # 关键点：基准必须取"本轮结束时刻 + 间隔"，而不是"本轮开始时刻 + 间隔"；
        # 否则单轮查询本身的耗时（含上游超时、域名解析）会被算进倒计时里，
        # 使倒计时提前归零、面板长时间停留在"同步中…"。
        # ── 阶段 6：本轮收尾，算出下次同步时刻并按时长休眠 ──
        # 用逐秒睡眠而非一次 sleep(interval)：可在 sleep 中途被 request_shutdown()/事件唤醒，
        # 使停止请求与"立即同步"都能秒级生效。
        _syncing = False  # 本轮同步已结束
# 下次同步计划时刻（Unix 时间戳）
        _next_sync_at = time.time() + int(cfg["sync_interval"])  # 下一轮同步的预计开始时刻
        for _ in range(int(cfg["sync_interval"])):
            if not _running:
                break
            if _force_sync_event.wait(1):  # 被"立即请求"唤醒（wait 既休眠 1s 又监听事件）
                _force_sync_event.clear()  # 清除事件，进入下一轮立即处理
                break  # 提前结束休眠，进入下一轮同步


# ======================================================================
# Web 面板服务端常量（刻意留在主模块）
#   注：Handler 类 / 路由表 / http_loop 已抽出为 web.py；此处只保留
#   _SKIP_BUTTON_HTML —— 它只有 5 行，且与「服务端按登录态条件注入」强耦合
#   （密码仍为出厂默认值时，才在改密页注入"暂时跳过"按钮），属服务端模板
#   拼装逻辑而非前端资源，故不随前端资源一起抽走。
# ======================================================================
# 首次登录强制改密页：密码仍为出厂默认值时，所有页面跳转至此
# "暂时跳过"按钮 HTML（仅在出厂默认密码状态下注入改密页）
_SKIP_BUTTON_HTML = (
    '<div style="text-align:center;margin-top:14px">'
    '<a href="#" onclick="skipChange();return false" '
    'style="font-size:13px;color:#6b7787;text-decoration:underline">暂时跳过，下次登录再改（本次会话有效）</a>'
    '</div>')


# ======================================================================
# 共享小工具（多域共用，故留在主模块）
#   注：报表生成 / Prometheus /metrics 指标导出 / 一键诊断包导出均已抽出为
#   report.py；get_local_ip / _ip_key 被 clients 与 report 两域使用，搬进
#   任一域都会让另一域反向依赖它。
# ======================================================================


def get_local_ip() -> str:
    """获取本机用于局域网出网的 IP 地址（供网络结构面板展示本机 IP）。

    gethostbyname 在多网卡/未配 DNS 时可能返回 127.0.0.1，改用 UDP 探测更准确：
    向公网地址发起「无数据的 connect」，由系统选出本机出口 IP，但并不会真正发包。
    """
    ip = "未知"  # 默认显示未知
    _s = None  # 临时套接字
    try:
        _s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 创建 UDP 套接字
        _s.connect(("8.8.8.8", 80))  # 任意公网地址，仅用于获取本机出口 IP（不发送真实数据）
        ip = _s.getsockname()[0]  # 获取本机用于出网的 IP 地址
    except OSError:  # UDP 探测失败时回退
        try:
            ip = socket.gethostbyname(socket.gethostname())  # 回退：通过主机名解析
        except OSError:  # 解析仍失败
            ip = "127.0.0.1"  # 最终回退到回环地址
    finally:  # 确保临时套接字被关闭
        if _s is not None:
            try: _s.close()  # 关闭临时套接字
            except Exception: pass
    return ip


def _ip_key(ip: str):
    """将 IP 字符串转为可排序键（按数值升序，使 1.2.0.1 排在 1.10.0.1 之前）。

    网络结构面板的客户端列表需要「按 IP 地址顺序」排列，数值排序比字典序更符合直觉。
    非法 IP（如主机名）退化为字符串排序，排在合法 IP 之后，避免异常中断列表渲染。
    """
    try:
        return (0, ipaddress.ip_address(ip))  # 合法 IP：用 ipaddress 提供的排序键
    except ValueError:  # 非合法 IP
        return (1, ip)  # 退化为字符串排序（排在合法 IP 之后）


# ======================================================================
# 审计日志（多域共享基础设施，故留在主模块）
#   注：配置备份/导入导出已抽出为 adminops.py；audit_log 被 alarm / report /
#   clients / modbus / licensing 五个域调用，搬走会让它们全部反向依赖运维域。
# ======================================================================


def _audit_log_dir() -> str:
    """审计日志所在目录（与 cfg.log_dir 保持同一口径，相对路径按 BASE_DIR 解析）。"""
    log_dir = cfg.get("log_dir", "logs") or "logs"
    if not os.path.isabs(log_dir):
        log_dir = os.path.join(BASE_DIR, log_dir)
    return log_dir


# ----------------------------------------------------------------------
# 审计日志完整性链（防篡改）
# ----------------------------------------------------------------------
# 为什么需要它（等保 2.0 三级「安全审计」条款 + 工业控制系统信息安全防护要求）：
#   审计记录应**防止未预期的删除、修改或覆盖**。
# 现状问题：
#   audit.log 是裸文本 append，任何人用记事本改一个字、删一行，
#   事后追溯时审计记录**无法自证没被改过** —— 不能自证的审计等于没有审计。
# 方案（哈希链）：
#   1) audit.log 的**行格式一个字都不动**（改了会连带破坏 adminops 的逐行解析、
#      现场已有日志、以及全部现存审计断言）；
#   2) 另建一个逐行对齐的链文件 logs/audit.chain，第 n 行是第 n 条记录的链值：
#          h0 = SHA256(链种子)
#          hn = SHA256( hn-1 + 0x1F + raw_line_n )
#      raw_line_n 是 audit.log 第 n 行的**原始内容**（不含换行符）。
#   3) 改任一行 → 从该行起后续全部链值对不上；要伪造就得把整条链连同后续
#      所有记录一起重算，篡改成本从"改一个字"抬升到"重写整个文件"。
# 为什么用独立文件而不是把链值写在 audit.log 行尾：
#   ① 行尾加字段会改变 _AUDIT_LINE_RE 的匹配结果，破坏现存解析与测试；
#   ② 链文件可单独设只读 ACL（见使用手册），权限收窄后篡改门槛更高。
# 残留风险（必须如实告知，不能假装"已不可篡改"）：
#   本机管理员仍可把 audit.log 与 audit.chain **一起**重算重写；链只能保证
#   "改了会被发现"，不能保证"改不了"。真正的不可篡改需要异地/只增介质留存
#   （本项目已提供 Syslog 转发与 SNMP Trap 两条离机通道用于此目的）。
# 降级原则：
#   链写入失败**绝不影响业务**（与 audit_log 一致，静默降级），但 audit_verify()
#   会如实报出"从第 N 条起未受保护"，绝不假装完整。
#
# 【为什么链要带"起始锚点" offset —— v1.5.0 真机走查暴露的假警报】
#   链最初是按"审计文件第 1 行"对齐的。这在全新机器上没问题，但在**已运行一段时间
#   的现网**上必然误报：audit.log 里已经有几百条历史记录，链却是从今天才开始的，
#   于是拿链的第 1 个值去比文件第 1 行 —— 立即判定"第 1 条记录被改动"，
#   而系统完全健康。合规功能一旦误报，运维就会（合理地）不再信它，
#   甚至去删掉链文件让红字消失 —— 比没有这个功能更糟。
#   因此链文件第一行是头部，记下**链从审计文件的第几条（0-based）开始**：
#       #WIN-NTP-AUDIT-CHAIN v2 offset=<N> created=<ISO> first=<首条链值>
#   校验时第 i 条链值比对审计文件的第 (offset+i) 条；offset 之前的记录
#   如实标为"启用前历史记录，未受保护"，而不是谎报成"被篡改"。
#
# 【防"把监控拆了"：锚点绊线文件】
#   只删链文件是最省事的规避手法。若删完又发生了新的管理操作，链会在原位置
#   重新建立，看起来一切正常 —— 旧记录的保护就此被静默洗掉。
#   故在**数据库所在目录**（生产环境 = BASE_DIR，与 logs/ 不同级；日志目录被
#   整目录清掉时锚点仍在）写一个 .audit_anchor，只记初始 offset 与首条链值：
#     · 锚点存在、链文件却不见或头部丢失 → 判定 unprotected（并提示"锚点显示链曾建立"）
#     · 锚点的 offset 与链头部的 offset 不一致 → 判定 broken（链被删除后重建过）
#   锚点只在链首次建立时写一次，不在写审计的热路径上。
# ----------------------------------------------------------------------

_AUDIT_CHAIN_NAME = "audit.chain"
_AUDIT_CHAIN_SEED = b"WIN_NTP_SERVER/audit-chain/v1"
_AUDIT_CHAIN_SEP = b"\x1f"  # 用 US(单元分隔符) 而不是 "\n"，避免与行内容歧义
_AUDIT_CHAIN_VER = 2

# 链文件头部：#WIN-NTP-AUDIT-CHAIN v2 offset=57 created=2026-09-30T16:27:00 first=<64hex>
_AUDIT_CHAIN_HDR_RE = re.compile(
    r"^#WIN-NTP-AUDIT-CHAIN\s+v(\d+)\s+offset=(\d+)\s+created=(\S+)\s+first=([0-9a-fA-F]{64})\s*$")

_AUDIT_ANCHOR_NAME = ".audit_anchor"

# 链头缓存：避免每次写审计都全量重读链文件（O(n²)）。
# 用 (mtime_ns, size) 做签名：外部改了链文件签名就变，缓存自动失效。
# 用 RLock 而不是 Lock：_audit_chain_append 需要在持锁状态下取链头。
# "offset" 允许为 None，语义是"链文件不存在或没有合法头部"。
_AUDIT_CHAIN_LOCK = threading.RLock()
_AUDIT_CHAIN_CACHE = {
    "sig": None,
    "seq": 0,
    "head": hashlib.sha256(_AUDIT_CHAIN_SEED).hexdigest(),
    "offset": None,
}


def _audit_log_path() -> str:
    """审计日志文件绝对路径。

    normpath 是为了**显示一致性**：cfg 里的 log_dir 可能是正斜杠（配置文件里
    写 `logs/`），os.path.join 拼出来就成了 `logs/audit.log` 落在 `D:\\...` 后面，
    面板上显示成 `D:/.../logs\\audit.log` 这种混合分隔符 —— 现场要照着这个路径
    去服务器上找文件，混合分隔符会让人以为自己看错了。
    """
    return os.path.normpath(os.path.join(_audit_log_dir(), "audit.log"))


def _audit_chain_path() -> str:
    """完整性链文件绝对路径。"""
    return os.path.normpath(os.path.join(_audit_log_dir(), _AUDIT_CHAIN_NAME))


def _audit_anchor_path() -> str:
    """锚点绊线文件路径：放在**数据库所在目录**，而非日志目录。

    刻意的位置选择：日志目录可能被整体清理/迁移（合规保留期到了删 logs/），
    锚点若也在里面就一起没了，绊线也就失效。数据库目录与日志目录在生产部署
    里是分开的（BASE_DIR/ntp_stats.db 与 BASE_DIR/logs/）。
    测试与 E2E 把 db_path 指到临时目录，锚点自然跟着落到临时目录，
    不会往工程目录里写垃圾。
    """
    db_path = cfg.get("db_path", "ntp_stats.db") or "ntp_stats.db"
    if not os.path.isabs(db_path):
        db_path = os.path.join(BASE_DIR, db_path)
    return os.path.normpath(os.path.join(os.path.dirname(db_path), _AUDIT_ANCHOR_NAME))


def _audit_anchor_read() -> dict:
    """读锚点；不存在或损坏返回 {}。"""
    path = _audit_anchor_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return {}
        d["_path"] = path
        return d
    except FileNotFoundError:
        return {}
    except Exception as e:  # 兜底：锚点坏了不能连累校验本身
        logging.debug("读取审计锚点失败: %s", e)
        return {"_path": path, "_corrupt": True}


def _audit_anchor_write(offset: int, first_head: str):
    """链首次建立时写一次锚点（失败只记日志，不能阻断审计写入）。

    **只写一次**：锚点存在且 offset 不同时**绝不覆盖** —— 覆盖会把"链被删除后
    重建"这件事的痕迹抹掉，绊线就白设了。不一致要原样留着，让 audit_verify()
    报出来。这一点是测试 `test_rebuilt_chain_is_detected_by_anchor_tripwire`
    专门锁住的（第一版实现就是无条件覆盖，绊线当场失效）。
    """
    path = _audit_anchor_path()
    try:
        old = _audit_anchor_read()
        if isinstance(old.get("offset"), int) and int(old["offset"]) != int(offset):
            logging.warning(
                "审计链的起始位置发生变化（锚点 %s → 本次 %s）：链文件疑似被删除后重建，"
                "完整性校验会报 broken", old.get("offset"), offset)
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"version": _AUDIT_CHAIN_VER, "offset": int(offset),
                       "first_head": first_head,
                       "created_at": util_time.fmt_dt()},
                      f, ensure_ascii=False, indent=2)
    except Exception as e:
        logging.warning("审计锚点写入失败（绊线失效，但审计与链本身不受影响）: %s", e)


def _audit_count_lines() -> int:
    """审计文件里**非空行**的条数（与 verify / 面板解析的行号口径完全一致）。"""
    try:
        with open(_audit_log_path(), "r", encoding="utf-8", errors="replace") as f:
            return sum(1 for ln in f if ln.strip())
    except Exception:  # 兜底：读失败按 0 处理（新建链时 offset 记 0 不会更差）
        return 0


def _audit_chain_step(prev_hex: str, raw_line: str) -> str:
    """计算下一条记录的链值：SHA256(前链值 + 分隔符 + 本行原文)。

    注意 raw_line 必须与写入 audit.log 的**同一个字符串**（不含换行），
    读写两侧口径必须完全一致，否则 verify 会全表报"被篡改"。
    编码固定 UTF-8；无法编码的字符用 replace 兜底（不抛异常）。
    """
    h = hashlib.sha256()
    h.update(prev_hex.encode("ascii"))
    h.update(_AUDIT_CHAIN_SEP)
    h.update(raw_line.encode("utf-8", "replace"))
    return h.hexdigest()


def _audit_chain_read() -> dict:
    """读出链文件，返回 {"offset": int|None, "items": [(seq, hash), ...], "header": str}。

    offset 为 None 表示"链文件不存在或没有合法头部"——调用方必须把它当成
    "未受保护"处理，不能当成"从头开始"，否则会重演 v1.5.0 那个假警报。

    坏行（不是 "序号 哈希" 两段）以 seq=0 返回，交给 audit_verify 报出来，
    而不是静默丢弃 —— 静默丢弃会把"文件被破坏"伪装成"链更短"。
    """
    path = _audit_chain_path()
    out = {"offset": None, "items": [], "header": ""}
    bad_header = False
    try:
        with open(path, "r", encoding="ascii", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                if ln.startswith("#"):
                    m = _AUDIT_CHAIN_HDR_RE.match(ln)
                    if m:
                        out["offset"] = int(m.group(2))
                        out["header"] = ln
                    else:
                        bad_header = True
                    continue
                parts = ln.split()
                if len(parts) == 2 and parts[0].isdigit():
                    out["items"].append((int(parts[0]), parts[1].lower()))
                else:
                    out["items"].append((0, ln.lower()))
        if bad_header and out["offset"] is None:
            out["header"] = "（头部无法识别）"
    except FileNotFoundError:
        return {"offset": None, "items": [], "header": ""}
    except Exception as e:  # 兜底：读链失败不能让调用方崩掉
        logging.debug("读取审计链失败: %s", e)
        return {"offset": None, "items": [], "header": ""}
    return out


def _audit_chain_state(fresh: bool = False) -> dict:
    """返回链的当前状态 (offset, seq, head)，带 (mtime,size) 签名缓存。

    fresh=True 表示"文件刚被写过，签名已过期，必须重读"。
    """
    path = _audit_chain_path()
    try:
        st = os.stat(path)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    with _AUDIT_CHAIN_LOCK:
        if not fresh and sig is not None and _AUDIT_CHAIN_CACHE["sig"] == sig:
            return (_AUDIT_CHAIN_CACHE["offset"], _AUDIT_CHAIN_CACHE["seq"],
                    _AUDIT_CHAIN_CACHE["head"])
        info = _audit_chain_read()
        items = info["items"]
        seq = len(items)
        # 只认格式良好的链值；末行是坏行时退化为种子（verify 会报出来）
        head = items[-1][1] if (items and items[-1][0] == seq) else \
            hashlib.sha256(_AUDIT_CHAIN_SEED).hexdigest()
        _AUDIT_CHAIN_CACHE.update({"sig": sig, "seq": seq, "head": head,
                                   "offset": info["offset"]})
        return (info["offset"], seq, head)


def _audit_chain_append(raw_line: str) -> str:
    """为一条已落盘的审计记录追加链值，返回新链头哈希。异常向上抛（由调用方降级）。"""
    path = _audit_chain_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _AUDIT_CHAIN_LOCK:
        offset, seq, head = _audit_chain_state()
        creating = (offset is None)
        if creating:
            # 首次建立：本条记录在审计文件里的 0-based 行号就是锚点。
            # 此刻 audit.log 里已经写入了本条，故减去 1。
            offset = max(0, _audit_count_lines() - 1)
        new_head = _audit_chain_step(head, raw_line)
        # newline="\n" 是关键：Windows 文本模式默认会把 \n 写成 \r\n，
        # 链文件就会被污染成 CRLF，跨平台/跨版本校验口径不一致。
        with open(path, "a" if not creating else "w", encoding="ascii", newline="\n") as f:
            if creating:
                f.write("#WIN-NTP-AUDIT-CHAIN v%d offset=%d created=%s first=%s\n"
                        % (_AUDIT_CHAIN_VER, offset,
                           util_time.fmt_iso(), new_head))
                _audit_anchor_write(offset, new_head)
            f.write("%d %s\n" % (seq + 1, new_head))
        try:
            st = os.stat(path)
            new_sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            new_sig = None
        _AUDIT_CHAIN_CACHE.update({"sig": new_sig, "seq": seq + 1, "head": new_head,
                                   "offset": offset})
        return new_head


def _audit_flatten(text) -> str:
    """把任意文本压成单行（CR/LF → 空格）。

    为什么必须压平：一条 audit_log 调用必须对应 audit.log 里**恰好一行**，
    否则 ① adminops 的逐行解析会把一条记录拆成多条（detail 只剩首行）；
    ② 链与日志行号错位，verify 会把正常日志误报成"被篡改"。
    """
    return str(text if text is not None else "").replace("\r", " ").replace("\n", " ")


# ----------------------------------------------------------------------
# 给新手：旁路 HMAC 签名（v1.6.0，M8 审计不可抵赖）
# ----------------------------------------------------------------------
# 原来的完整性链用固定种子，谁都能照着算法重算一遍，只能防"手滑改坏"，
# 防不了"有人刻意改完再重算链"。这里另开一个 audit.sig，用本机随机密钥
# 给每条记录算 HMAC-SHA256。旧链算法一个字都不改 —— 历史 audit.chain 不会被
# 判成篡改，升级后新写的记录才逐步获得签名，属于平滑迁移。
# ----------------------------------------------------------------------
_AUDIT_SIG_LOCK = threading.Lock()


def _audit_sig_path() -> str:
    """旁路签名文件路径（与审计日志同目录）。"""
    return os.path.join(_audit_log_dir(), "audit.sig")


def _audit_key_path() -> str:
    """本机 HMAC 密钥路径（首次用到时随机生成，只创建一次）。"""
    return os.path.join(_audit_log_dir(), "audit.key")


def _audit_key() -> bytes:
    """取本机 HMAC 密钥；没有就独占创建，避免两个线程生成出不同密钥。"""
    path = _audit_key_path()
    try:
        with open(path, "rb") as f:
            key = f.read()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = os.urandom(32)  # secrets 等价，32 字节随机密钥
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    except FileExistsError:
        with open(path, "rb") as f:
            return f.read()
    except Exception as exc:
        logging.debug("审计签名密钥写盘失败（本次仍用内存密钥）：%s", exc)
    return key


def _audit_sig_line(key: bytes, line_no: int, raw_line: str) -> str:
    """算一行的签名文本：行号 + 空格 + HMAC 十六进制。"""
    mac = hmac.new(key, ("%d\x00%s" % (line_no, raw_line)).encode("utf-8"),
                   hashlib.sha256).hexdigest()
    return "%d %s\n" % (line_no, mac)


def audit_signature_verify() -> dict:
    """校验旁路签名；返回结论字典，任何异常都不抛给调用方。

    status: ok（全部记录都有有效签名）/ partial（仅部分，升级中）/ missing
    （旧版本升级后尚无签名，历史记录不判篡改）/ broken（签名对不上，明确报警）。
    """
    out = {"status": "missing", "signed": 0, "verified": 0, "first_bad": None,
           "sig_file": _audit_sig_path()}
    try:
        with open(_audit_log_path(), "r", encoding="utf-8", errors="replace") as f:
            records = [ln.rstrip("\r\n") for ln in f if ln.strip()]
    except OSError:
        return out
    try:
        with open(_audit_sig_path(), "r", encoding="ascii") as f:
            sigs = [ln.strip().split(" ", 1) for ln in f if ln.strip()]
    except FileNotFoundError:
        out["status"] = "missing" if records else "ok"
        return out
    except Exception:
        out["status"] = "broken"
        return out
    if not sigs:
        out["status"] = "missing" if records else "ok"
        return out
    try:
        key = _audit_key()
    except Exception:
        out["status"] = "broken"
        return out
    out["signed"] = len(sigs)
    for i, item in enumerate(sigs):
        if len(item) != 2:
            out.update(status="broken", first_bad=i + 1)
            return out
        try:
            line_no = int(item[0])
        except ValueError:
            out.update(status="broken", first_bad=i + 1)
            return out
        if line_no < 0 or line_no >= len(records):
            out.update(status="broken", first_bad=i + 1)
            return out
        expected = _audit_sig_line(key, line_no, records[line_no]).split(" ", 1)[1].strip()
        if not hmac.compare_digest(expected, item[1].strip()):
            out.update(status="broken", first_bad=i + 1)
            return out
        out["verified"] += 1
    out["status"] = "partial" if out["verified"] < len(records) else "ok"
    return out


def audit_log(action: str, detail: str, client_ip: str = "-"):
    """写审计日志（logs/audit.log）：谁在什么时间从哪个 IP 做了什么操作。

    写入后立即为这一行生成完整性链值（logs/audit.chain），使审计记录
    事后可自证未被修改/删除；校验入口见 audit_verify()。

    记录范围：配置修改、密码修改、授权激活等管理类操作。
    审计日志失败静默降级（不阻断业务操作）；链写入失败同样降级，
    但 audit_verify() 会如实报出"从第 N 条起未受保护"。
    """
    try:
        log_dir = _audit_log_dir()
        os.makedirs(log_dir, exist_ok=True)
        ts = util_time.fmt_dt()
        raw = "[%s] [%s] %s: %s" % (ts, _audit_flatten(client_ip),
                                    _audit_flatten(action), _audit_flatten(detail))
        with open(os.path.join(log_dir, "audit.log"), "a", encoding="utf-8") as f:
            f.write(raw + "\n")  # 写入审计记录
        try:  # 旁路签名：与主链分开，失败也不影响业务
            line_no = max(0, _audit_count_lines() - 1)
            with _AUDIT_SIG_LOCK:
                with open(_audit_sig_path(), "a", encoding="ascii", newline="\n") as sf:
                    sf.write(_audit_sig_line(_audit_key(), line_no, raw))
        except Exception as exc:
            logging.debug("审计旁路签名写入失败（记录已落盘）：%s", exc)
        try:  # 链写入单独包一层：链失败不能推翻"记录已落盘"这一事实
            _audit_chain_append(raw)
        except Exception as e:
            logging.warning("审计完整性链写入失败（该条记录已落盘但未受保护）: %s", e)
    except Exception:
        pass  # 审计日志失败不影响业务


def audit_verify() -> dict:
    """校验审计日志与完整性链是否逐行对齐，返回结构化结论。

    Returns:
        {
          "status": "ok" | "unprotected" | "partial" | "broken" | "truncated" | "missing",
          "lines": 审计记录条数（非空行）,
          "chained": 链文件覆盖条数,
          "first_bad": 首个不一致的 1-based 行号（无则 None）,
          "unprotected_prefix": 链开始**之前**、未受保护的历史记录条数（= 链起始锚点）,
          "chain_offset": 链头部的起始锚点, "anchor_offset": 锚点绊线记录的起始锚点,
          "head": 链头哈希（用于离机留存对账）,
          "file"/"chain_file"/"anchor_file": 三个文件的路径,
          "message": 中文结论（直接给面板显示）
        }

    status 语义：
        ok           链覆盖范围内的记录全部一致；unprotected_prefix > 0 表示这是
                     启用链之前的存量记录（**正常**，属升级场景，不是问题）
        unprotected  链文件不存在 / 没有可识别头部（= 一条都保护不了）—— 需要立即排查
        partial      链比应有长度短（链文件被删改过，或链建立晚于最新记录）
        broken       ① 第 first_bad 条与链值不符（该行被改动过）；
                     ② 链的起始锚点与锚点绊线不一致（链被删除后重建过）
        truncated    链比日志长 —— 日志尾部被删行/截断
        missing      审计日志文件不存在（尚无管理操作被记录）
    """
    log_path = _audit_log_path()
    chain_path = _audit_chain_path()
    anchor = _audit_anchor_read()
    base = {"lines": 0, "chained": 0, "first_bad": None, "unprotected_prefix": 0,
            "chain_offset": None, "anchor_offset": anchor.get("offset"),
            "head": hashlib.sha256(_AUDIT_CHAIN_SEED).hexdigest(),
            "file": log_path, "chain_file": chain_path,
            "anchor_file": anchor.get("_path", "")}
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            records = [ln.rstrip("\r\n") for ln in f]
    except FileNotFoundError:
        base.update({"status": "missing", "message": "审计日志文件不存在（尚无管理操作被记录）"})
        return base
    except Exception as e:  # 兜底：读日志失败也不能让接口 500
        base.update({"status": "missing", "message": "审计日志读取失败：%s" % e})
        return base
    # 空行不算记录：audit_log 只在结尾写一个 \n，正常不会产生空行；
    # 但外部编辑（补空行）必须不能蒙混过关 —— 因此链的校验对象与这里保持同一集合。
    records = [r for r in records if r.strip()]
    info = _audit_chain_read()
    chains = info["items"]
    offset = info["offset"]
    n_log, n_chain = len(records), len(chains)

    head = hashlib.sha256(_AUDIT_CHAIN_SEED).hexdigest()
    first_bad = None
    reason = ""

    if offset is None:
        # 没有合法头部 = 没有可用的链。这里**绝不能**把 offset 当 0 ——
        # 那正是 v1.5.0 的健康系统误报"第 1 条被改动"的成因。
        base.update({"lines": n_log, "chained": 0, "status": "unprotected",
                     "message": ("共 %d 条审计记录，但完整性链%s —— 这些记录无法自证未被修改。"
                                 "若并非首次启用，请立即排查 %s 是否被删除。"
                                 % (n_log,
                                    "文件不存在" if n_chain == 0 else "没有可识别的头部",
                                    chain_path))})
        if anchor.get("offset") is not None:
            base["message"] += ("\n主目录下的锚点 %s 显示链曾建立于第 %s 条之后（%s），"
                                "说明该文件被删除过。"
                                % (anchor.get("_path"), anchor.get("offset"),
                                   anchor.get("created_at", "?")))
        return base

    # 锚点与链头部的起始位置不一致 → 链被删除后重建过（最省事的规避手法）
    if anchor.get("offset") is not None and int(anchor["offset"]) != int(offset):
        base.update({"lines": n_log, "chained": n_chain, "chain_offset": offset,
                     "unprotected_prefix": offset, "status": "broken",
                     "message": ("完整性链的起始位置从第 %s 条变成了第 %s 条 —— "
                                 "链文件被删除后重新建立过，旧记录的保护已丢失"
                                 "（锚点：%s）。"
                                 % (anchor.get("offset"), offset,
                                    anchor.get("_path", "")))})
        return base

    # 链从 offset 开始，故第 i 条链值应比对 records[offset + i]
    covered = max(0, n_log - offset)
    for i in range(min(n_chain, covered)):
        seq, value = chains[i]
        if seq != i + 1:
            first_bad = offset + i + 1
            reason = ("完整性链第 %d 行序号为 %s（期望 %d）—— 链文件被插入或删除过记录行。"
                      % (i + 1, seq, i + 1))
            break
        expect = _audit_chain_step(head, records[offset + i])
        if value != expect:
            first_bad = offset + i + 1
            reason = "第 %d 条审计记录内容与链值不符 —— 该行在落盘之后被改动过。" % (offset + i + 1)
            break
        head = value

    base.update({"lines": n_log, "chained": n_chain, "first_bad": first_bad,
                 "chain_offset": offset, "unprotected_prefix": offset, "head": head})
    if first_bad is not None:
        base.update({"status": "broken", "message": reason})
    elif n_chain == 0:
        base.update({"status": "unprotected",
                     "message": "完整性链%s没有可校验的记录 —— 请确认它是否被清空过。"
                                % ("中" if os.path.exists(chain_path) else "文件不存在，")})
    elif n_chain > covered:
        base.update({"status": "truncated",
                     "message": "完整性链覆盖了 %d 条记录，而审计日志从第 %d 条起只剩 %d 条 —— "
                                "日志尾部（或整个文件）被删除/截断过。"
                                % (n_chain, offset + 1, covered)})
    elif n_chain < covered:
        base.update({"status": "partial",
                     "message": "链只覆盖到第 %d 条，其后 %d 条记录尚无链值"
                                "（若非首次启用，说明链文件被删改过）。"
                                % (offset + n_chain, covered - n_chain)})
    else:
        note = ("（前 %d 条为启用完整性链之前写入的历史记录，未受保护，属正常）" % offset
                if offset > 0 else "")
        base.update({"status": "ok",
                     "message": ("全部 %d 条审计记录链值校验通过，未被修改或删除。"
                                 if offset == 0 else
                                 "链覆盖的 %d 条审计记录校验通过，未被修改或删除%s。"
                                 % (n_chain, note))})
    return base


# ======================================================================
# Web 路由鉴权声明表
# ======================================================================
# 重构动机：
#   原实现中「一条路由的鉴权级别」由它在 do_GET/do_POST 里的**物理位置**决定
#   —— 写在第几道关卡之前，就获得第几级的权限。这带来两个真实风险：
#     ① 新增路由时若复制粘贴到靠前的位置，会静默获得更宽的访问权限，
#        没有任何测试或告警会提示；
#     ② 想知道「到底哪些接口对外公开」，只能通读近千行的关卡与分支，
#        安全审计无法快速完成。
#   现在改为显式声明：每个路径在此登记级别，关卡按级别统一拦截，
#   业务分支自带 level 守卫，**位置不再决定权限**。
#
# 失败方向（fail-closed）：
#   未登记的路由一律按最严级别 AUTH_LOGIN 处理。忘记登记不会导致暴露，
#   只会导致「本该公开的接口要求登录」—— 属安全侧的失败。
#
# 纪律保障：
#   tests/test_route_auth.py 会扫描源码中出现的所有路由字面量，逐一断言
#   已在此登记，且断言未登记路径返回 AUTH_LOGIN。新增路由而不登记会让
#   测试直接失败，无法通过发版。
AUTH_PUBLIC = 0      # 完全公开：不查 IP 白名单、不查激活、不查登录
AUTH_IP_ONLY = 1     # 仅查 IP 白名单（未激活时也必须可达的激活页）
AUTH_ACTIVATED = 2   # IP 白名单 + 已激活，无需登录（登录页/健康检查/指标）
AUTH_PSK = 3         # IP 白名单 + 已激活 + 预共享密钥（PSK 校验在各业务分支内）
AUTH_LOGIN = 4       # 完整：IP 白名单 + 激活 + 面板会话（默认级别）

# 键格式 "METHOD /path"，便于区分同一路径的不同方法
ROUTE_AUTH = {
    # ---- 完全公开 ----
    # 授权工具需从未授权机器上取机器码，故不能受白名单限制
    "GET /api/machine-code": AUTH_PUBLIC,
    # 激活接口：机器尚未激活时必须可达，否则无法完成授权
    "POST /api/activate": AUTH_PUBLIC,

    # ---- 仅 IP 白名单 ----
    "GET /activate": AUTH_IP_ONLY,

    # ---- 需激活、无需登录 ----
    "GET /login": AUTH_ACTIVATED,
    "GET /auth/sso/login": AUTH_ACTIVATED,     # 单点登录发起（跳转统一认证平台）
    "GET /auth/sso/callback": AUTH_ACTIVATED,  # 单点登录回调（建立面板会话）
    "GET /metrics": AUTH_ACTIVATED,     # Prometheus 采集，不含敏感信息
    "GET /health": AUTH_ACTIVATED,      # 存活探针
    "GET /ready": AUTH_ACTIVATED,       # 就绪探针
    "POST /api/login": AUTH_ACTIVATED,  # 登录本身当然不能要求先登录

    # ---- 免登录下载（登录页右下角入口，仅要求已激活 + IP 白名单，无需登录）----
    # 目的：现场终端在未登录面板的情况下，也能自行取用校时脚本 / 说明文档 / 客户端。
    "GET /api/download/ntp-windows": AUTH_ACTIVATED,   # Windows 校时脚本
    "GET /api/download/ntp-linux": AUTH_ACTIVATED,     # Linux 校时脚本
    "GET /api/download/ntp-guide": AUTH_ACTIVATED,     # 校时设置说明文档
    "GET /api/download/client": AUTH_ACTIVATED,        # NTP 客户端安装包（v1.3.1 起免登录）

    # ---- 预共享密钥（受管客户端专用，终端不可能持有管理员会话）----
    "GET /api/client/pkg": AUTH_PSK,
    "POST /api/client/heartbeat": AUTH_PSK,

    # ---- 页面 ----
    "GET /": AUTH_LOGIN,
    "GET /index.html": AUTH_LOGIN,
    "GET /change-password": AUTH_LOGIN,

    # ---- 面板只读接口 ----
    "GET /api/status": AUTH_LOGIN,
    "GET /api/stats": AUTH_LOGIN,
    "GET /api/clients": AUTH_LOGIN,
    "GET /api/managed-clients": AUTH_LOGIN,
    "GET /api/topology": AUTH_LOGIN,
    "GET /api/modbus-clients": AUTH_LOGIN,
    "GET /api/log": AUTH_LOGIN,
    "GET /api/app-logs": AUTH_LOGIN,
    "GET /api/modbus-logs": AUTH_LOGIN,
    "GET /api/alarm-stats": AUTH_LOGIN,
    "GET /api/alarms": AUTH_LOGIN,          # 告警事件历史（v1.5.0 告警中心）
    "GET /api/alarms/export": AUTH_LOGIN,   # 导出是数据外带，角色另在 ROUTE_MIN_ROLE 收严
    "GET /api/drift": AUTH_LOGIN,
    "GET /api/license-status": AUTH_LOGIN,
    "GET /api/offset-history": AUTH_LOGIN,
    "GET /api/sync-audit": AUTH_LOGIN,
    "GET /api/report": AUTH_LOGIN,
    "GET /api/report/export": AUTH_LOGIN,   # 结构化导出是数据外带，角色另在 ROUTE_MIN_ROLE 收严
    "GET /api/config": AUTH_LOGIN,
    "GET /api/config/schema": AUTH_LOGIN,
    "GET /api/redundancy": AUTH_LOGIN,   # 双机冗余对端互检状态（只读）

    # ---- 面板下载类接口 ----
    "GET /api/config/export": AUTH_LOGIN,
    "GET /api/config/import": AUTH_LOGIN,
    "GET /api/diagnose": AUTH_LOGIN,

    # ---- 面板写接口 ----
    "POST /api/logout": AUTH_LOGIN,
    "POST /api/alarm-silence": AUTH_LOGIN,
    "POST /api/alarm-channel/test": AUTH_LOGIN,
    "GET /api/acceptance": AUTH_LOGIN,
    "GET /api/replica/export": AUTH_LOGIN,
    "POST /api/replica/import": AUTH_LOGIN,
    "POST /api/config": AUTH_LOGIN,
    "POST /api/config/import": AUTH_LOGIN,
    "POST /api/reload": AUTH_LOGIN,
    "POST /api/restart": AUTH_LOGIN,
    "POST /api/change-password": AUTH_LOGIN,       # 改密需已登录（超管会话免校验旧密码）
    "POST /api/skip-password-change": AUTH_LOGIN,
    "POST /api/upstream/request": AUTH_LOGIN,
    "POST /api/ntp/test": AUTH_LOGIN,

    # ---- 面板管理接口（多用户 + RBAC / API 访问令牌）----
    # 这里的 AUTH_LOGIN 只表达"要登录"；真正的角色门槛在下面的 ROUTE_MIN_ROLE
    # （这四条都是 ROLE_ADMIN）—— 两张表职责正交，别混着看。
    "GET /api/users": AUTH_LOGIN,
    "POST /api/users": AUTH_LOGIN,
    "GET /api/tokens": AUTH_LOGIN,
    "POST /api/tokens": AUTH_LOGIN,

    # ---- 数据库运维（备份 / 恢复 / 压缩，P1-7）----
    "GET /api/db/info": AUTH_LOGIN,
    "GET /api/db/backups": AUTH_LOGIN,
    "POST /api/db/backup": AUTH_LOGIN,
    "POST /api/db/restore": AUTH_LOGIN,      # 破坏性：覆盖生产库，角色另在 ROUTE_MIN_ROLE 收严
    "POST /api/db/vacuum": AUTH_LOGIN,
    "POST /api/db/maintenance": AUTH_LOGIN,  # 存储治理白名单（vacuum/checkpoint/prune/backup）

    # ---- 同步审计查询与导出（P1-9）----
    "GET /api/audit": AUTH_LOGIN,
    "GET /api/audit/actions": AUTH_LOGIN,
    "GET /api/audit/export": AUTH_LOGIN,
    "GET /api/audit/verify": AUTH_LOGIN,

    # ---- 运行报表定时推送（P1-6）----
    "GET /api/report/push": AUTH_LOGIN,
    "POST /api/report/push": AUTH_LOGIN,       # 立即推送一次
    "POST /api/report/push/test": AUTH_LOGIN,  # 只测通道连通性

    # ---- 客户端升级包管理（多版本 / 灰度，P1-8）----
    "GET /api/upgrade/packages": AUTH_LOGIN,
    "POST /api/upgrade/packages": AUTH_LOGIN,       # 上传新版本包
    "POST /api/upgrade/packages/rollout": AUTH_LOGIN,  # 灰度下发（按 IP 名单）

    # ---- 服务端自身 OTA（上传 / 替换 / 回滚，P2-16）----
    "GET /api/ota/status": AUTH_LOGIN,
    "POST /api/ota/upload": AUTH_LOGIN,
    "POST /api/ota/apply": AUTH_LOGIN,
    "POST /api/ota/rollback": AUTH_LOGIN,

    # ---- HTTPS 证书管理（P2-12）----
    "GET /api/cert/info": AUTH_LOGIN,
    "POST /api/cert/upload": AUTH_LOGIN,
    "POST /api/cert/generate": AUTH_LOGIN,

    # ---- 双因素认证 TOTP（P2-13，自服务）----
    "GET /api/totp": AUTH_LOGIN,
    "POST /api/totp": AUTH_LOGIN,

    # ---- 集成通道状态与连通性测试 ----
    "GET /api/snmp": AUTH_LOGIN,
    "POST /api/snmp/test": AUTH_LOGIN,
    "GET /api/syslog": AUTH_LOGIN,
    "POST /api/syslog/test": AUTH_LOGIN,
    "GET /api/refclock": AUTH_LOGIN,
    "GET /api/ptp": AUTH_LOGIN,
}

# 前缀路由：路径中含变量段，无法用精确匹配
ROUTE_AUTH_PREFIX = (
    ("POST", "/api/managed-clients/", AUTH_LOGIN),  # 受管客户端各类动作
    ("POST", "/api/clients/", AUTH_LOGIN),          # /api/clients/<ip>/note
)


# ======================================================================
# 面板角色（多用户 + RBAC）
#   与 ROUTE_AUTH 是**正交**的两件事，务必分清：
#     ROUTE_AUTH      —— 这个接口要不要登录？（公开 / 激活 / PSK / 登录）
#     ROUTE_MIN_ROLE  —— 以什么身份才够？（只读 / 运维 / 管理员）
#   故 ROUTE_AUTH 的取值一律不变，角色是叠加在其上的一道关卡。
#
#   为什么是"阶梯"而不是可自由勾选的权限位：
#     本面板的运维动作只有十来个，阶梯模型一句话能讲清
#     （只读 / 能改配置 / 能管账号），而权限位矩阵在现场极容易配出
#     一堆没人能解释的组合，出问题也没法复盘。
#
#   失败方向（fail-closed）：未登记的路由一律要求 ROLE_ADMIN。
#   忘记登记不会导致越权，只会导致"本该只读的接口要求管理员"——属安全侧的失败。
# ======================================================================
ROLE_VIEWER = "viewer"      # 只读：看状态/报表/日志，改不了任何东西
ROLE_OPERATOR = "operator"  # 运维：可改配置、下发客户端、重启服务
ROLE_ADMIN = "admin"        # 管理员：额外可管账号、签发令牌、看审计

ROLE_RANK = {ROLE_VIEWER: 0, ROLE_OPERATOR: 1, ROLE_ADMIN: 2}


def role_rank(role: str) -> int:
    """返回角色的阶梯序号；未知角色返回 -1（fail-closed，绝不当作高权限）。"""
    return ROLE_RANK.get((role or "").strip().lower(), -1)


def role_at_least(actual: str, required: str) -> bool:
    """判断 actual 角色是否达到 required 的要求。

    未知角色一律不达标：库里被人手写了一个不存在的角色名时应当**拒绝**而非放行。
    """
    got, need = role_rank(actual), role_rank(required)
    return got >= 0 and need >= 0 and got >= need


# 路由的**最低角色**要求（键同样为 "METHOD /path"）
ROUTE_MIN_ROLE = {
    # ---- 页面：能登录就能打开（真正的权限在下面的 API 上，页面本身不含数据）----
    "GET /": ROLE_VIEWER,
    "GET /index.html": ROLE_VIEWER,
    "GET /change-password": ROLE_VIEWER,

    # ---- 只读接口：只读账号也要能看到运行状态，否则"值班只看不动"就无从谈起 ----
    "GET /api/status": ROLE_VIEWER,
    "GET /api/stats": ROLE_VIEWER,
    "GET /api/clients": ROLE_VIEWER,
    "GET /api/managed-clients": ROLE_VIEWER,
    "GET /api/topology": ROLE_VIEWER,
    "GET /api/modbus-clients": ROLE_VIEWER,
    "GET /api/log": ROLE_VIEWER,
    "GET /api/app-logs": ROLE_VIEWER,
    "GET /api/modbus-logs": ROLE_VIEWER,
    "GET /api/alarm-stats": ROLE_VIEWER,
    "GET /api/alarms": ROLE_VIEWER,          # 告警事件历史（v1.5.0 告警中心）
    "GET /api/alarms/export": ROLE_OPERATOR,  # 导出是数据外带，与 /api/audit/export 同级
    "GET /api/drift": ROLE_VIEWER,
    "GET /api/license-status": ROLE_VIEWER,
    "GET /api/offset-history": ROLE_VIEWER,
    "GET /api/sync-audit": ROLE_VIEWER,
    "GET /api/report": ROLE_VIEWER,
    "GET /api/report/export": ROLE_OPERATOR,  # 导出是数据外带（含客户端 IP 与机器码），与 /api/alarms/export 同级
    "GET /api/config": ROLE_VIEWER,          # 只读查看配置（口令已脱敏）
    "GET /api/config/schema": ROLE_VIEWER,   # 扩展配置的渲染清单（值同样已脱敏）
    "GET /api/redundancy": ROLE_VIEWER,      # 双机冗余互检状态（只读）
    # 注：/api/download/* 已移至 ROUTE_AUTH 的 AUTH_ACTIVATED（免登录下载），
    # 不再走角色关卡，故此处无需登记角色要求。

    # ---- 自服务：任何登录用户都能改自己的口令 / 注销 / 跳过强制改密 ----
    "POST /api/logout": ROLE_VIEWER,
    "POST /api/change-password": ROLE_VIEWER,       # 跨用户改密在业务分支内另查管理员
    "POST /api/skip-password-change": ROLE_VIEWER,

    # ---- 日常运维：会改变运行状态，但不动账号与安全配置 ----
    "POST /api/config": ROLE_OPERATOR,
    "POST /api/config/import": ROLE_OPERATOR,
    "POST /api/reload": ROLE_OPERATOR,
    "POST /api/alarm-silence": ROLE_OPERATOR,
    "POST /api/alarm-channel/test": ROLE_OPERATOR,
    "GET /api/acceptance": ROLE_VIEWER,
    "GET /api/replica/export": ROLE_VIEWER,
    "POST /api/replica/import": ROLE_ADMIN,
    "POST /api/upstream/request": ROLE_OPERATOR,
    "POST /api/ntp/test": ROLE_OPERATOR,
    "GET /api/config/export": ROLE_OPERATOR,   # 导出含授权文件，不给只读账号
    "GET /api/config/import": ROLE_OPERATOR,
    "GET /api/diagnose": ROLE_OPERATOR,        # 诊断包含日志与库，属敏感材料

    # ---- 管理动作：破坏性操作或涉及账号/凭证，仅管理员 ----
    "POST /api/restart": ROLE_ADMIN,
    "GET /api/users": ROLE_ADMIN,
    "POST /api/users": ROLE_ADMIN,
    "GET /api/tokens": ROLE_ADMIN,
    "POST /api/tokens": ROLE_ADMIN,

    # ---- 集成通道：看状态只需只读；发测试包会对外发包，算运维动作 ----
    "GET /api/snmp": ROLE_VIEWER,
    "GET /api/syslog": ROLE_VIEWER,
    "GET /api/refclock": ROLE_VIEWER,
    "GET /api/ptp": ROLE_VIEWER,
    "POST /api/snmp/test": ROLE_OPERATOR,
    "POST /api/syslog/test": ROLE_OPERATOR,

    # ---- 数据库运维：备份/压缩可回退，算日常运维；恢复覆盖生产库，仅管理员 ----
    "GET /api/db/info": ROLE_VIEWER,
    "GET /api/db/backups": ROLE_VIEWER,
    "POST /api/db/backup": ROLE_OPERATOR,
    "POST /api/db/vacuum": ROLE_OPERATOR,
    "POST /api/db/restore": ROLE_ADMIN,
    # 存储治理统一入口（v1.5.0）。整条路由定在 OPERATOR：
    # 动作白名单**刻意不含 restore**（vacuum / checkpoint / prune / clear / backup），
    # 其中 clear（清空历史数据表）是不可逆动作，已在 web.py 里对该动作单独要求 ROLE_ADMIN，
    # 其余动作只做回收/清理超期日志/备份。将来若要往里加恢复类动作，
    # 必须同样做单动作鉴权 —— 这是本表里最容易埋雷的一处，故写在这里。
    "POST /api/db/maintenance": ROLE_OPERATOR,

    # ---- 审计查询与导出：审计记录含设备指纹与登录轨迹，仅管理员 ----
    "GET /api/audit": ROLE_ADMIN,
    "GET /api/audit/actions": ROLE_ADMIN,
    "GET /api/audit/export": ROLE_ADMIN,
    "GET /api/audit/verify": ROLE_ADMIN,

    # ---- 报表推送 ----
    "GET /api/report/push": ROLE_VIEWER,
    "POST /api/report/push": ROLE_OPERATOR,
    "POST /api/report/push/test": ROLE_OPERATOR,

    # ---- 升级包管理：会上线新版本，算运维动作 ----
    "GET /api/upgrade/packages": ROLE_VIEWER,
    "POST /api/upgrade/packages": ROLE_OPERATOR,
    "POST /api/upgrade/packages/rollout": ROLE_OPERATOR,

    # ---- 服务端自身 OTA：替换正在运行的程序本体，破坏性最强，仅管理员 ----
    "GET /api/ota/status": ROLE_ADMIN,
    "POST /api/ota/upload": ROLE_ADMIN,
    "POST /api/ota/apply": ROLE_ADMIN,
    "POST /api/ota/rollback": ROLE_ADMIN,

    # ---- HTTPS 证书：涉及私钥与传输安全，仅管理员 ----
    "GET /api/cert/info": ROLE_ADMIN,
    "POST /api/cert/upload": ROLE_ADMIN,
    "POST /api/cert/generate": ROLE_ADMIN,

    # ---- TOTP 是自服务：任何登录用户都能管自己的二次验证 ----
    # （跨用户操作在业务分支里另查管理员，与 /api/change-password 同款做法）
    "GET /api/totp": ROLE_VIEWER,
    "POST /api/totp": ROLE_VIEWER,
}

ROUTE_MIN_ROLE_PREFIX = (
    ("POST", "/api/managed-clients/", ROLE_OPERATOR),  # 受管客户端各类动作
    ("POST", "/api/clients/", ROLE_OPERATOR),          # /api/clients/<ip>/note
)


# ======================================================================
# Web 服务器句柄（保留在组合根）
#   注：单实例保护与进程管理已抽出为 instance.py；这里只剩 _http_server ——
#   它由 http_loop() 创建、由 main() 的 finally 关闭，两边都在主模块。
# ======================================================================
# ThreadingHTTPServer 句柄（http_loop() 创建，供 main.finally server_close）
_http_server = None  # http_loop() 里创建的 ThreadingHTTPServer 句柄（供 main.finally 做 server_close 优雅关闭）




# ======================================================================
# 主入口
# ======================================================================
def _parse_cli_args():
    """解析并返回命令行参数（全部 --xxx 开关在此登记，main 只负责编排）。"""
    ap = argparse.ArgumentParser(description="局域网 NTP 授时服务器（带监控面板）")  # 创建命令行参数解析器
    # 注册所有命令行参数：参数名、类型/动作、帮助说明
    ap.add_argument("--ntp-port", type=int, help="NTP UDP 端口（默认 123，需管理员）")
    ap.add_argument("--http-port", type=int, help="监控面板 HTTP 端口（默认 18080）")
    ap.add_argument("--test", action="store_true", help="测试模式：自动使用高位端口，无需管理员")
    ap.add_argument("--config", default="config.ini", help="配置文件路径")
    ap.add_argument("--no-license-check", action="store_true", help="跳过授权验证（仅限调试）")
    ap.add_argument("--show-machine-code", action="store_true", help="显示本机机器码并退出")
    ap.add_argument("--stop", action="store_true", help="停止已在运行的实例并退出")
    ap.add_argument("--restart", action="store_true", help="先停止旧实例再启动（等同于 --stop 后再启动）")
    ap.add_argument("--force", action="store_true", help="忽略 PID 文件锁强制启动（仅限排障）")
    return ap.parse_args()


def _init_paths():
    """把相对路径解析为绝对路径并确保日志目录存在。"""
    # 将相对路径解析为基于脚本目录的绝对路径
    # 原因：当以 SYSTEM 账户通过计划任务运行时，工作目录可能不是脚本所在目录
    if not os.path.isabs(cfg["log_dir"]):
        cfg["log_dir"] = os.path.join(BASE_DIR, cfg["log_dir"])      # 日志目录转绝对路径
    if not os.path.isabs(cfg["db_path"]):
        cfg["db_path"] = os.path.join(BASE_DIR, cfg["db_path"])      # 数据库路径转绝对路径
    if not os.path.isabs(cfg["activation_file"]):
        cfg["activation_file"] = os.path.join(BASE_DIR, cfg["activation_file"])  # 激活文件路径转绝对路径

    os.makedirs(cfg["log_dir"], exist_ok=True)      # 确保日志目录存在
# PID 文件路径（单实例保护，%LOCALAPPDATA% 下的 pid 文件）
    instance._PID_FILE = os.path.join(cfg["log_dir"], "ntp_server.pid")  # PID 文件放在日志目录下


def preflight_check(args):
    """启动前自检：真正监听端口/打开数据库之前发现配置或环境错误。"""
    """启动前自检：检查管理员权限、目录可写性、端口占用、授权、配置等。

    返回 (ok: bool, msgs: list[str])。
    ok=True 表示可以通过自检；ok=False 表示必须修复后才能启动。
    """
    msgs = []
    ok = True

    # 1. 管理员权限（绑定 123 端口 + 修改系统时间需要）
    if sys.platform == "win32":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
        except Exception:
            is_admin = False
        if not is_admin and cfg["ntp_port"] <= 1024:
            ok = False
            msgs.append("未以管理员身份运行，无法绑定低端口 NTP 端口（<=1024）")
    else:
        # Linux：绑定 123 端口与校时均需 root/CAP_SYS_TIME
        try:
            is_root = os.geteuid() == 0
        except AttributeError:
            is_root = False
        if not is_root and cfg["ntp_port"] <= 1024:
            ok = False
            msgs.append("未以 root 身份运行，无法绑定低端口 NTP 端口（<=1024）")
        elif not is_root:
            msgs.append("当前非 root，系统时钟校正（步进/微调）不可用；如需校时请以 root 运行")

    # 2. 日志目录可写
    try:
        test_file = os.path.join(cfg["log_dir"], ".write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)  # 删除文件
    except Exception as e:
        ok = False
        msgs.append(f"日志目录不可写: {cfg['log_dir']} ({e})")

    # 3. 数据库目录可写
    try:
        db_dir = os.path.dirname(cfg["db_path"])
        os.makedirs(db_dir, exist_ok=True)
        test_file = os.path.join(db_dir, ".write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)  # 删除文件
    except Exception as e:
        ok = False
        msgs.append(f"数据库目录不可写: {cfg['db_path']} ({e})")

    # 4. 端口占用检查（NTP/HTTP/Modbus）
    def _port_in_use(port, proto="tcp"):
        """检查端口是否已被占用"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))  # 绑定到指定地址
            s.close()
            return False
        except OSError:
            return True

    for proto, port, name in [("udp", cfg["ntp_port"], "NTP"), ("tcp", cfg["http_port"], "HTTP")]:
        if _port_in_use(port, proto):
            ok = False
            msgs.append(f"{name} 端口 {port}/{proto.upper()} 已被占用")

    modbus_enabled = cfg.get("modbus_enabled", False)
    if modbus_enabled and _port_in_use(cfg.get("modbus_port", 5020), "tcp"):
        ok = False
        msgs.append(f"Modbus TCP 端口 {cfg.get('modbus_port', 5020)}/TCP 已被占用")

    # 5. 授权文件（未激活时仅警告，不阻止启动；这样用户可以首次访问面板激活）
    if LICENSE_REQUIRED and not args.test and not os.path.exists(cfg["activation_file"]):
        msgs.append("尚未激活授权，请在 Web 面板完成激活（地址见启动后的日志输出）")

    # 6. 上游服务器配置检查
    if cfg.get("clock_source", "upstream") == "upstream":
        servers = [s.strip() for s in cfg.get("upstream_servers", "").split(",") if s.strip()]
        if not servers:
            ok = False
            msgs.append("clock_source=upstream 但未配置上游 NTP 服务器")

    # 7. 管理员默认密码警告
    default_passwords = ("admin@123", "admin", "123456", "password")
    if cfg.get("admin_password", "") in default_passwords:
        msgs.append("当前使用默认/弱管理员密码，建议修改 config.ini 中的 admin_password")

    if ok and not msgs:
        msgs.append("PREFLIGHT OK")
    return ok, msgs


def _apply_cli_overrides(args):
    """测试模式与命令行端口覆盖（必须在日志初始化之前）。"""
    # ---- 测试模式与命令行端口覆盖 ----
    if args.test:
        cfg["ntp_port"] = 1123                       # 测试模式使用高位 NTP 端口，无需管理员
        cfg["http_port"] = 8081                      # 测试模式使用高位 HTTP 端口
        cfg["clock_step_threshold"] = 1e9            # 测试模式不校正系统时钟
    if args.ntp_port:
        cfg["ntp_port"] = args.ntp_port               # 命令行覆盖 NTP 端口
    if args.http_port:
        cfg["http_port"] = args.http_port             # 命令行覆盖 HTTP 端口


def _init_logging(args):
    """日志三出口初始化：文件轮转 / 控制台 / Windows 事件日志。"""
    # basicConfig 必须在所有 logging 调用之前执行，否则 root logger 提前初始化会导致 FileHandler 失效
    # 当以 SYSTEM 账户通过计划任务运行时，sys.stdout 可能为 None，需判断后再添加 StreamHandler
    level = getattr(logging, cfg.get("log_level", "INFO").upper(), logging.INFO)
    fmt = "%(asctime)s [%(levelname)s] %(message)s"
    log_handlers = []
    # 文件日志：按大小轮转
    try:
        file_handler = logging.handlers.RotatingFileHandler(
            os.path.join(cfg["log_dir"], "ntp_server.log"),
            encoding="utf-8",
            maxBytes=max(1, int(cfg.get("log_max_size_mb", 10))) * 1024 * 1024,
            backupCount=max(1, int(cfg.get("log_max_files", 5))) - 1,
        )
        file_handler.setFormatter(logging.Formatter(fmt))
        log_handlers.append(file_handler)
    except Exception as e:
        print(f"文件日志初始化失败: {e}", file=sys.stderr)
    # 仅当 stdout 是交互式终端时才挂控制台日志处理器：
    # 若输出被重定向到文件（面板重启 helper 正是如此），仍挂会让日志重复落盘、文件无界增长。
    try:
        _stdout_is_tty = bool(sys.stdout is not None and sys.stdout.isatty())  # 判断是否为交互终端
    except (ValueError, OSError):
        _stdout_is_tty = False  # 句柄异常时按非交互处理
    if _stdout_is_tty:
        sh = logging.StreamHandler(sys.stdout)  # 控制台输出处理器
        sh.setFormatter(logging.Formatter(fmt))
        log_handlers.append(sh)  # 标准输出日志（服务运行时可能无）
    # Windows 事件日志：仅在 Windows、非测试模式且 log_eventlog=True 时启用
    if sys.platform == "win32" and cfg.get("log_eventlog", True) and not args.test:
        try:
            evh = winlog._init_windows_eventlog_handler(fmt)
            if evh:
                log_handlers.append(evh)
        except Exception:
            pass
    logging.basicConfig(
        level=level,                          # 日志级别由配置决定
        format=fmt,
        handlers=log_handlers if log_handlers else [logging.NullHandler()],  # 同时输出到文件和标准输出
    )
    logging.info("NTP 服务器进程已启动 (PID=%d, frozen=%s)", os.getpid(), getattr(sys, "frozen", False))


def _run_preflight(args):
    """执行自检并按规定级别输出结论；不通过则 sys.exit(2)。"""
    # ---- 启动前自检 ----
    # 目的：在真正监听端口/打开数据库前发现配置或环境错误，给出明确错误码
    pre_ok, pre_msgs = preflight_check(args)
    for msg in pre_msgs:
        if pre_ok:
            if msg == "PREFLIGHT OK":
                logging.info("[PREFLIGHT] %s", msg)
            else:
                logging.warning("[PREFLIGHT WARN] %s", msg)
        else:
            logging.error("[PREFLIGHT FAIL] %s", msg)
    if not pre_ok:
        logging.error("启动自检未通过，服务已中止。请根据上方错误修复后再启动。")
        sys.exit(2)  # 以非零退出码结束进程


def _single_instance_guard(args):
    """单实例保护 + PID 文件注册 + 信号处理器注册。"""
    # ---- 单实例保护 ----
    if args.force:
        logging.warning("--force：忽略 PID 文件锁，强制启动（可能造成端口冲突）")
        instance._remove_pid_file()                              # 删除旧 PID 文件，避免 check_existing_instance 误判
    elif instance.check_existing_instance():
        print(f"\n已有 NTP 服务器实例在运行。", file=sys.stderr)  # 提示用户已有实例
        _cmd_hint = "ntp_server.exe" if sys.platform == "win32" else "python3 ntp_server.py"  # 按平台给出命令名
        print(f"如需停止：{_cmd_hint} --stop", file=sys.stderr)   # 给出停止命令
        print(f"如需重启：{_cmd_hint} --restart", file=sys.stderr) # 给出重启命令
        sys.exit(1)                                   # 退出，禁止多实例同时运行

    # 注册 PID 清理 + 信号处理
    atexit.register(instance._remove_pid_file)                 # 正常退出时自动删除 PID 文件
    atexit.register(storage.close_db)                          # L7：解释器退出时关闭 DB 连接
    instance._register_windows_close_handler()                 # Windows 控制台 X 关闭事件捕获
    if threading.current_thread() is threading.main_thread():
        # signal.signal 只能在主线程调用；Windows Service 模式下 main() 运行在
        # pywin32 的服务工作线程中，需跳过信号注册（停机由 SCM → request_shutdown 控制）
        signal.signal(signal.SIGINT, instance._signal_handler)      # Ctrl+C 信号处理
        if sys.platform == "win32":
            # Windows 额外处理 SIGBREAK（Ctrl+Break）和 SIGTERM
            try:
                signal.signal(signal.SIGBREAK, instance._signal_handler)  # Ctrl+Break 信号
            except (AttributeError, ValueError):
                pass                                         # 旧版 Python/平台不支持则忽略
            try:
                signal.signal(signal.SIGTERM, instance._signal_handler)   # 服务停止时收到的终止信号
            except (AttributeError, ValueError):
                pass
        else:
            signal.signal(signal.SIGTERM, instance._signal_handler)      # Linux/macOS 终止信号
            try:
                signal.signal(signal.SIGHUP, instance._signal_handler)      # Linux 终端挂起/配置重载信号
            except (AttributeError, ValueError):
                pass
    else:
        logging.info("非主线程运行（Windows Service 模式），跳过信号注册，停机由服务控制器管理")

    instance._write_pid_file()                                 # 写入当前进程 PID，用于单实例保护和后续停止


def _log_startup_banner(args):
    """打印启动横幅（本机 IP / 端口 / 层级 / 上游），返回本机 IP。"""
    if args.test:
        logging.warning("测试模式：NTP->%d, HTTP->%d（不校正系统时钟）",
                        cfg["ntp_port"], cfg["http_port"])  # 记录测试模式端口信息

    logging.info("=" * 56)
    logging.info("局域网 NTP 授时服务器 启动")
    # 获取局域网 IP（gethostbyname 可能返回 127.0.0.1，用 UDP 探测更准确）
    local_ip = "未知"                                   # 默认显示未知
    _ip_sock = None
    try:
        _ip_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # 创建 UDP 临时套接字
        _ip_sock.connect(("8.8.8.8", 80))                # 连接公网 DNS（不实际发数据）
        local_ip = _ip_sock.getsockname()[0]             # 获取本机用于出网的 IP 地址
    except Exception:
        try:
            local_ip = socket.gethostbyname(socket.gethostname())      # 回退：通过主机名解析
        except Exception:
            pass                                         # 再失败则保持"未知"
    finally:
        if _ip_sock:
            _ip_sock.close()                             # 关闭临时 UDP 套接字
    logging.info("本机 IP：%s", local_ip)               # 输出本机 IP 供用户访问面板
    logging.info("NTP 端口：%d  面板端口：%d  层级：%d",
                 cfg["ntp_port"], cfg["http_port"], cfg["stratum"])  # 输出核心配置
    logging.info("上游服务器：%s", cfg["upstream_servers"])           # 输出上游 NTP 服务器列表
    logging.info("=" * 56)
    return local_ip  # 授权提示要用到本机 IP


def _license_gate(args, local_ip):
    """授权验证（网页机器码 + 授权码模式）。"""
    # ---- 授权验证（网页机器码 + 授权码模式）----
    # 授权总开关 LICENSE_REQUIRED 硬编码为 True，不允许通过 config.ini 关闭。
    # 仅命令行 --test / --no-license-check 用于开发调试时跳过。
    if args.test or args.no_license_check:
# 是否已激活（True=已授权或试用期内，False=未激活或过期）
        licensing._activated = True                                # 调试模式下强制标记为已激活
        logging.warning("授权验证已跳过（测试/调试模式）")
    else:
        licensing.check_activation()                               # 读取 activation.dat 验证授权/试用期
        if licensing._activated and not licensing._in_grace:
            logging.info("授权已激活: %s", licensing._activation_info.get("message", ""))
        elif licensing._activated and licensing._in_grace:
            logging.warning("=" * 56)
            logging.warning("%s", licensing._activation_info.get("message", ""))  # 输出试用期状态
            _scheme = "https" if cfg.get("http_tls_enabled", True) else "http"
            logging.warning("请尽快访问网页面板激活：%s://%s:%d/activate", _scheme, local_ip, cfg["http_port"])  # 提示激活页面地址（默认 HTTPS）
            logging.warning("=" * 56)
        else:
            logging.error("=" * 56)
            logging.error("尚未激活且试用期已到期！请访问网页面板进行激活：")
            logging.error("  %s://%s:%d/activate", webauth.panel_scheme(), local_ip, cfg["http_port"])  # 提示激活页面地址
            logging.error("  本机机器码: %s", licensing.get_machine_code())                # 输出机器码
            logging.error("=" * 56)


# ----------------------------------------------------------------------
# 给新手：这个函数是"开机总装配"，把后台干活的线程一个一个开起来。
# 顺序有讲究：先准备登录密码、记下当前时钟做参照、检查能不能改系统时间，
# 再建好数据库并开网页面板 —— 网页永远先开，这样即使还没激活授权，
# 用户也能打开页面去激活。随后开始转发日志、定时报表、双机互检等。
# 只有授权已通过（或还在试用期），才会真正开 NTP 对时、Modbus、SNMP 等
# 对外服务：这就是下面 if licensing._activated 那个判断的意思。
# 最后还有两个"打扫卫生"的后台线程：一个是每 10 分钟删掉过期日志、
# 长期不来的设备记录和过期的登录状态；另一个盯着 config.ini，发现被改
# 了就自动重新读一遍（见 adminops.config_watcher_loop）。
# 这些线程开完函数就返回，不会卡在这里等它们。
# ----------------------------------------------------------------------
def _start_services(args):
    """按依赖顺序启动全部服务与后台线程。"""
    # ---- 初始化登录验证 ----
    webauth.ensure_admin_password_first_run()                   # 首跑随机口令 + 强制改密（H5，须在 init_auth 前）
    webauth.init_auth()                                          # 从配置计算管理员密码哈希
    tamper.reset_tamper_anchor()                         # 建立时钟防篡改锚点
    # 启用 SeSystemtimePrivilege（SetSystemTime/SetSystemTimeAdjustment 的前置条件：
    # 该特权在令牌中默认禁用，不显式启用则 slew/step 校时返回 1314）
    if upstream.enable_systemtime_privilege():
        if sys.platform == "win32":
            logging.info("SeSystemtimePrivilege 已启用（系统时钟校正能力就绪）")
        else:
            logging.info("时钟校正权限检查通过（root / CAP_SYS_TIME，系统时钟校正能力就绪）")
    else:
        if sys.platform == "win32":
            logging.warning("无法启用 SeSystemtimePrivilege，系统时钟校正（步进/微调）可能不可用")
        else:
            logging.warning("当前非 root 或缺少 CAP_SYS_TIME，系统时钟校正（步进/微调）不可用")
    if cfg.get("clock_slew_enabled", True):
        upstream.slew_capability_check()                          # 启动即检测 slew 能力（读+写探测）

    storage.init_db()                                            # 初始化 SQLite 数据库和表结构
    storage.start_db_flush_thread()                              # 启动后台批量写库线程（v1.2.7 新增，高并发刚需）

    # HTTP 面板始终启动（无论是否激活，都需提供网页用于激活和监控）
    t_http = threading.Thread(target=web.http_loop, daemon=True)  # 后台守护线程运行 HTTP 服务器
    t_http.start()                                       # 启动面板服务

    # Syslog 集中转发：刻意放在授权检查之后、其它服务之前启动。
    # 理由：等保/审计要求"未激活、启动失败这类事件也必须留痕"，若等激活后才启动转发，
    # 恰恰会把最需要审计的那段日志漏在本地。未启用时是空操作。
    syslog_fwd.start_syslog_forwarding()

    # 运行报表定时推送：与 Syslog 同理放在授权检查之后、且**不受"是否已激活"限制**。
    # 理由：报表是运维自动掌握设备状态的唯一途径，"未激活 / 试用到期"这类需要人介入的
    # 状态恰恰最该被主动推出去，而不是等运维哪天登面板才发现。未启用时是空操作。
    report.start_report_push()

    # 双机冗余互检：与报表/Syslog 同理放在授权检查之后，且不受"是否已激活"限制。
    # 理由：两台服务器互为备份时，"另一台挂了"这件事无论本机激活与否都该让运维知道。
    # 未启用（redundancy_enabled=false）时是空操作（线程起来后每轮发现无对端即休眠）。
    redundancy.start_redundancy()
    # 独立体检线程：互检线程卡住 / 时间不可信 / 磁盘将满 / 证书临期 / 监控停采，
    # 不再依赖"有人来读面板或 /metrics"才被发现。
    redundancy.start_health_watchdog()

    # 网络发现（ARP 邻居表）后台刷新：预热 IP→MAC 映射。
    # 放在授权检查**之前**、且不受"是否已激活"限制：面板在未激活状态下也能看
    # 到已接入终端的 MAC（排查现场问题恰恰常见于还没激活的时候）。
    # 纯只读的系统调用，失败也不影响主流程（netdisc 内部已降级为空表）。
    netdisc.start_background_refresh()

    # NTP/Modbus 服务在已激活（含试用期）时启动
    if licensing._activated:
        start_ntp_service()                              # 启动 NTP UDP 服务和上游同步线程
        modbus.start_modbus_service()                           # 启动 Modbus TCP 转发线程
        snmp.start_snmp_service()                               # 启动 SNMP 只读代理（未启用则空操作）
        refclock.start_refclock()                               # 启动参考源读取（GPS/北斗；未启用则空操作）
        ptp.start_ptp_service()                                 # 启动 PTP 主时钟（未启用则空操作）
        # 启动授权/试用期监控线程
        threading.Thread(target=licensing.grace_watcher, daemon=True).start()  # 启动后台授权监控线程

    # 后台清理线程：定期清理长期离线客户端 + 过期日志 + 过期会话 + 授权检查
    def pruner():
        storage.prune_old_logs()                                 # 启动时清理一次过期日志
        webauth.cleanup_expired_sessions()                       # 启动时清理一次过期会话
        licensing.check_license_expiry()                           # 启动时检查一次授权状态
        while _running:
            time.sleep(600)                              # 每 10 分钟执行一轮
            storage.prune_clients()                              # 删除长期离线客户端记录
            storage.prune_old_logs()                             # 删除超期日志记录
            webauth.cleanup_expired_sessions()                   # 清理过期会话
            webauth._cleanup_login_failures()                    # 清理过期登录失败记录
            licensing.check_license_expiry()                       # 检查授权是否过期
    threading.Thread(target=pruner, daemon=True).start()  # 启动后台清理线程

    # 配置文件监视线程：外部修改 config.ini 后自动热重载
    threading.Thread(target=adminops.config_watcher_loop, daemon=True).start()


def _shutdown_cleanup():
    """优雅关闭：先 drain DB 队列，再逐个释放端口，最后恢复时钟调整率。"""
    # ── 1. DB flush 线程优雅退出（先发 __SHUTDOWN__ 让它 drain 完队列再 join）──
    # 为什么在最前面：flush 线程里可能有最后一批刚入队的 NTP/Modbus 请求记录，
    # 必须先 drain 落盘，后续的 socket 关闭才不会丢数据。
    storage.stop_db_flush_thread(timeout=3.0)

    # ── 2. 显式关闭各 socket（daemon 线程随进程退出自动回收，但显式关闭能让端口立即释放，
    #     避免 SCM 重启时出现 "端口被占用" 绑定失败）──
    try:
        if _http_server is not None:
            _http_server.server_close()  # ThreadingHTTPServer.server_close() 关闭底层 socket
            logging.info("HTTP 面板 server_close 完成")
    except Exception as _e:
        logging.warning("HTTP server_close 异常（可忽略）：%s", _e)
    try:
        if ntp_udp._ntp_server_socket is not None or ntp_udp._ntp_server_socket6 is not None:
            ntp_udp.close_ntp_sockets()   # v4/v6 一并关闭 + 停止多播播发
            logging.info("NTP UDP socket 已关闭（v4/v6）")
    except Exception as _e:
        logging.warning("NTP socket close 异常（可忽略）：%s", _e)
    try:
        if modbus._modbus_server_socket is not None:
            modbus._modbus_server_socket.close()
# Modbus TCP server socket 句柄
            modbus._modbus_server_socket = None
            logging.info("Modbus TCP socket 已关闭")
    except Exception as _e:
        logging.warning("Modbus socket close 异常（可忽略）：%s", _e)
    try:
        snmp.stop_snmp_service()   # 关闭 SNMP 代理并释放 UDP 端口
    except Exception as _e:
        logging.warning("SNMP 关闭异常（可忽略）：%s", _e)
    try:
        ptp.stop_ptp_service()   # 关闭 PTP 主时钟并释放 UDP 319/320
    except Exception as _e:
        logging.warning("PTP 关闭异常（可忽略）：%s", _e)
    try:
        refclock.stop_refclock()   # 停止参考源读取并释放串口
    except Exception as _e:
        logging.warning("参考源关闭异常（可忽略）：%s", _e)
    try:
        report.stop_report_push()   # 停止报表定时推送线程
    except Exception as _e:
        logging.warning("报表推送关闭异常（可忽略）：%s", _e)
    try:
        redundancy.stop_redundancy()   # 停止冗余对端互检线程
    except Exception as _e:
        logging.warning("冗余互检关闭异常（可忽略）：%s", _e)
    try:
        storage.close_db()   # L7：显式关闭持久 DB 连接，确保 WAL 优雅落盘、句柄释放
    except Exception as _e:
        logging.warning("DB 关闭异常（可忽略）：%s", _e)

    # ── 3. 恢复系统默认时钟调整率（最后做，确保前面的 socket 关闭过程不产生额外时钟偏移）──
    # 若进程在 slew 微调中被终止，残留的 SetSystemTimeAdjustment 值会让系统时钟持续偏快/偏慢
    upstream.slew_stop()
    logging.info("NTP 服务主循环已退出（优雅关闭完成）")


# ----------------------------------------------------------------------
# 给新手：main 是整个程序的起点。直接运行、命令行运行、或被 Windows 服务
# 拉起来，最后都会走到这里。它自己不干具体活，只按顺序把"开机步骤"列出来，
# 每一步的做法都在上面那些下划线开头的函数里（如 _init_logging 管日志）。
# 想弄懂开机过程，从这个函数的第一行顺着往下读一遍就够了。
# 中间有几个会提前结束的分支：--show-machine-code（只显示机器码）、
# --stop（只停掉旧程序）、--restart（先停旧程序，再继续往下启动新的）。
# ----------------------------------------------------------------------
def main():
    """主入口：一行一个阶段，编排逻辑集中在此，具体实现下沉到各阶段函数。

    阶段顺序是有讲究、不可随意调换的（每处依赖关系见各函数的 docstring）：
      解析命令行 → 显示机器码 → 加载配置 → 路径解析 → --stop/--restart
      → 端口覆盖 → 日志初始化 → 启动自检 → 单实例保护 → 启动横幅
      → 授权验证 → 启动服务 → 主循环（由 _shutdown_cleanup 收尾）
    """
    global _running  # 声明需要修改的全局变量
    args = _parse_cli_args()  # 解析命令行输入

    # ---- 只显示机器码后退出（不加载配置、不碰日志文件）----
    if args.show_machine_code:
        mc = licensing.get_machine_code()                     # 计算本机硬件指纹机器码
        print(f"本机机器码: {mc}")                   # 输出到控制台
        print("请将此机器码输入网页激活页面，或发送给授权码生成方获取授权码。")
        return                                       # 不继续启动服务

    config.load_config(args.config)                 # 配置域：config.py 负责加载与 schema 校验
    # 出厂默认 SNMP 团体字 / 客户端 PSK 为空：首次运行随机生成并持久化，杜绝硬编码弱凭据
    if not args.test:
        config.ensure_secret_persisted("snmp_community", lambda: __import__("secrets").token_hex(8))
        config.ensure_secret_persisted("client_mgmt_psk", lambda: secrets.token_hex(16))
    _init_paths()                                   # 相对路径 → 绝对路径，并确定 PID 文件位置

    # ---- --stop：仅停止旧实例后退出（必须在 _init_paths 之后，PID 路径才有值）----
    if args.stop:
        ok = instance.stop_existing_instance(timeout=6.0)    # 根据 PID 文件停止旧实例
        print(f"停止旧实例：{'成功' if ok else '失败'}", flush=True)
        return                                       # 停止后不启动新实例

    # ---- --restart：先停止旧实例 ----
    if args.restart:
        instance.stop_existing_instance(timeout=6.0)         # 先停止旧实例
        time.sleep(1.0)                              # 等待端口释放，避免新实例启动失败

    _apply_cli_overrides(args)                      # 测试模式端口与命令行覆盖
    _init_logging(args)                             # 日志就绪后才开始写日志
    _run_preflight(args)                            # 自检不通过会 sys.exit(2)
    _single_instance_guard(args)                    # PID 锁 + 信号处理

    local_ip = _log_startup_banner(args)            # 打印启动横幅，返回本机 IP（授权提示要用）
    _license_gate(args, local_ip)                   # 未激活时给出可操作的激活入口
    _start_services(args)                           # 启动 NTP/Modbus/SNMP/报表/冗余等

    # 给新手：到这里所有后台线程都已经开好，总指挥自己只需"待着别退出"。
    # 这个循环每秒醒一次，检查 _running 开关；开关变 False（服务被停止、
    # 按了 Ctrl+C）就结束。外面这层 try/except/finally 是保险：
    # 被 Ctrl+C 打断时把开关关掉；不管正常结束还是被打断，最后都一定会
    # 执行 finally 里的 _shutdown_cleanup()，把数据存盘、端口释放干净。
    try:
        while _running:  # 条件为真时持续循环（_running=False 时优雅退出，供服务模式停机）
            time.sleep(1)                                # 主线程睡眠，守护线程持续工作
    except KeyboardInterrupt:
        _running = False                                 # 设置退出标志
        logging.info("收到中断信号，正在关闭…")
    finally:
        _shutdown_cleanup()


def _hard_exit(code: int):
    """硬退出进程（跳过 Python 级 finally/atexit，交给外部 helper 脚本接管）。

    为什么不用 sys.exit：
      面板重启场景需要立即终止当前进程并让外部 PowerShell helper 脚本拉起新实例。
      sys.exit 会跑一遍 Python 级 finally/atexit 链，耗时且可能被阻塞（SQLite busy、
      socket 未关闭完全等），而 helper 脚本需要进程退出后立即接手。
      os._exit 直接调用 C 级 exit，不跑任何 Python 清理，正好满足需求。

    历史：v1.2.1 修复，旧实现用 DETACHED_PROCESS 拉起 helper 再 sys.exit，
    helper 会被父进程连带终止（临时 .ps1 残留为铁证）。当前方案经隔离复现验证。

    Args:
        code: 退出码。1 让 SCM/计划任务 RestartOnFailure 兜底拉起；
              0 让 helper 的 Start-Process 直接拉起新实例。
    """
    os._exit(code)


# ----------------------------------------------------------------------
# 给新手：这是"请停下来"的按钮。Windows 服务被停止时会调用它。
# 它不直接杀进程，只是把 _running 开关拨成 False，让 main 里的主循环
# 自己走完；再顺手通知负责写数据库的后台线程："把手里剩下的数据存完
# 再退出"。这样既不会丢最后几笔记录，也不会留下端口被占着的问题。
# ----------------------------------------------------------------------
def request_shutdown():
    """请求服务优雅停机（供 Windows Service 的 SvcStop 调用）。

    仅设置退出标志，主循环每秒检查一次后自然退出；
    HTTP/NTP/Modbus 守护线程随进程结束自动回收。

    v1.2.7 新增：往 _db_queue 塞一个退出哨兵，让后台 flush 线程
    把队列里剩余的请求记录全部落盘再退出，不丢数据。
    """
    global _running
# 主循环运行标志（request_shutdown() 置 False，线程主循环据此退出）
    _running = False  # 设置退出标志（各主循环看到后自行退出）
    # 通知后台 flush 线程：处理完队列里积压的数据后退出（优雅落盘）
    # 注意：flush 线程本身在 while _running 循环里会因为 _running=False 退出，
    # 但队列里可能还有一批刚入队的未处理数据。塞哨兵可以让它先 drain 完再退。
    try:  # 异常捕获，put_nowait 失败说明队列已满且 flush 线程还在跑，跳过也无妨
        _db_queue.put_nowait(("__SHUTDOWN__",))  # 退出哨兵（单元素元组，类型标签就是 "__SHUTDOWN__"）
    except queue.Full:  # 预期：队列满了（降级同步写，不丢数据）
        # 队列满了（flush 线程处理太慢），那就等 _running=False 让它自然退出吧
        pass  # 不做额外处理，flush 线程还在跑，总有机会落盘


if __name__ == "__main__":
    main()                                               # 脚本直接执行时进入主入口
