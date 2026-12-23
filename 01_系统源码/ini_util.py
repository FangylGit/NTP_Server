# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】"读 config.ini"这件事只在这里做
# ======================================================================
# 主程序和安装器都要读同一个配置文件，如果两边各写一份读法，很容易
# 一边能读、一边读不了。所以这里提供一个统一的 read_ini。
# 两个容易踩坑的地方已经在这里处理好了：文件开头可能带一个看不见的
# 特殊字符（BOM），不去掉会导致读不出设置；配置值里带 % 号时不能被
# 当成特殊语法解释。
# 关键判断：文件不存在不报错，返回一个"空配置"，等于全用默认值。
# ======================================================================
"""INI 配置文件读取（单一数据源）.

为什么独立成纯工具模块：config.ini 的读取在「主程序 config.py」与「独立安装器
install_service.py」两处都需要，但二者上下文不同 —— 主程序 import ntp_server 后
走 load_config 写入 ns.cfg；安装器是独立 exe，绝不能反向依赖整个服务器栈。
若把读取逻辑塞进 config.py，安装器就得 import 整个 ntp_server（重且可能在安装期
触发副作用）。故把「打开 config.ini 的正确姿势」抽成不依赖任何域模块的纯函数：

  · encoding="utf-8-sig" —— 自动剥离 UTF-8 BOM。历史上 config.ini 带 BOM 直接
    导致启动失败（键名被 BOM 污染），这是必守约定，集中一处避免再犯；
  · interpolation=None —— 关闭 %(name)s 插值，避免带 % 的值（如密码、URL）被误解析。

两处调用方统一走本函数，BOM / 插值语义不再有第二份实现（消灭手抄 cp.read 漂移）。
"""
import os
from configparser import ConfigParser


# ----------------------------------------------------------------------
# 给新手：主程序和安装器都通过它读 config.ini。
# 下面的 if 是"文件在不在"的判断：在才真正读，不在就返回一个空配置，
# 让调用方自然走默认值，不会因此启动失败。
# ----------------------------------------------------------------------
def read_ini(path, *, interpolation=None):
    """读取 INI 配置文件，返回已 read 的 ConfigParser（UTF-8 BOM 已剥离、插值已关）。

    :param path: 配置文件路径
    :param interpolation: 传给 ConfigParser 的插值策略，默认 None（关闭 %(name)s 插值）
    :return: ConfigParser 实例；文件不存在时返回空解析器（等价于「无配置，走默认值」）
    """
    cp = ConfigParser(interpolation=interpolation)
    if path and os.path.exists(path):
        cp.read(path, encoding="utf-8-sig")
    return cp
