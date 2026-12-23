# -*- coding: utf-8 -*-
"""pytest 共享配置：将 01_系统源码/ 目录加入模块搜索路径。"""
import os  # 导入 os 模块供本程序使用
import sys  # 导入 sys 模块供本程序使用

# 计算项目根目录（tests 现在位于 01_系统源码/tests/，需向上退两级）
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# 把源码目录加入 sys.path，供测试导入 ntp_server
sys.path.insert(0, os.path.join(PROJECT_ROOT, "01_系统源码"))
