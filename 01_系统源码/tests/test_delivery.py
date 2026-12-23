# -*- coding: utf-8 -*-
"""交付文件编码一致性测试。

背景（真实缺陷）：stop.bat 曾被编辑器另存为 UTF-8，而 Windows 中文控制台默认
代码页为 936(GBK)，导致运行 stop.bat 时 `echo 15 秒后自动关闭…` 显示为一串乱码
（其余 4 个 bat 均为 GBK，正常显示）。为彻底杜绝此类回归，此处固化以下不变量：
  1. 交付目录 客户端文件/ 下的所有 .bat 必须是 GBK 编码；
  2. config.ini 必须是 UTF-8 编码（Python 端显式以 utf-8 读取）；
  3. 构建脚本 copy_client_file 必须能把 UTF-8 的 bat 源自动归一化为 GBK。
"""
import os  # 导入 os 模块用于文件路径拼接与存在性判断
import tempfile  # 导入 tempfile 模块用于生成临时文件，避免污染真实目录

import build_release as br  # 导入被测的构建脚本模块（其 __main__ 保护保证导入无副作用）

# 交付目录：客户端文件/
CLIENT_DIR = br.CLIENT_DIR  # 复用构建脚本中定义的客户端文件目录常量


def _decode_ok(raw: bytes, enc: str) -> bool:
    """判断字节串能否用指定编码解码（不抛异常即视为可解码）。"""
    try:
        raw.decode(enc)  # 尝试解码
        return True  # 成功
    except UnicodeDecodeError:
        return False  # 失败


def test_client_bat_files_are_gbk_not_utf8():
    """客户端文件/ 下所有 bat 必须为 GBK；含中文者不得是 UTF-8（否则 cmd 中乱码）。"""
    bat_files = [f for f in os.listdir(CLIENT_DIR) if f.lower().endswith(".bat")]  # 收集所有 bat
    assert bat_files, "客户端文件/ 下未找到任何 .bat 文件"  # 至少应存在 5 个 bat
    for name in bat_files:  # 逐个校验
        path = os.path.join(CLIENT_DIR, name)  # 拼出完整路径
        raw = open(path, "rb").read()  # 以二进制读取，绕开本机默认编码
        assert _decode_ok(raw, "gbk"), f"{name} 无法以 GBK 解码（中文控制台将乱码）"  # 必须可 GBK 解码
        has_non_ascii = any(b >= 0x80 for b in raw)  # 是否含非 ASCII 字节（即含中文）
        if has_non_ascii:  # 仅对含中文的文件做“非 UTF-8”判断
            assert not _decode_ok(raw, "utf-8"), (  # 若还能按 UTF-8 解码，说明被误存为 UTF-8
                f"{name} 含中文但仍可按 UTF-8 解码，疑似被误存为 UTF-8，"
                f"在 GBK 控制台会显示乱码"
            )


def test_config_ini_is_utf8():
    """config.ini 必须是 UTF-8（Python 以 encoding='utf-8' 读取，缺失会读配置失败）。"""
    path = os.path.join(CLIENT_DIR, "config.ini")  # 配置文件路径
    raw = open(path, "rb").read()  # 二进制读取
    assert _decode_ok(raw, "utf-8"), "config.ini 无法以 UTF-8 解码"  # 必须可 UTF-8 解码


def test_copy_client_file_normalizes_utf8_bat_to_gbk():
    """copy_client_file 应把 UTF-8（无 BOM）的 bat 源文件落地为 GBK。"""
    with tempfile.TemporaryDirectory() as tmp:  # 使用临时目录，测试后自动清理
        src = os.path.join(tmp, "src.bat")  # 构造一个 UTF-8 的“坏”源文件
        open(src, "wb").write("@echo off\necho 完成。\n".encode("utf-8"))  # 写入 UTF-8 中文
        dst = os.path.join(tmp, "dst.bat")  # 目标文件
        br.copy_client_file(src, dst)  # 执行归一化复制
        raw = open(dst, "rb").read()  # 读取落地字节
        assert _decode_ok(raw, "gbk"), "落地文件应可 GBK 解码"  # 落地应为 GBK
        assert not _decode_ok(raw, "utf-8"), "落地文件不应仍是 UTF-8"  # 不应保留 UTF-8
        assert "完成。" in raw.decode("gbk"), "落地内容应保持中文原文"  # 内容不得损坏


def test_copy_client_file_keeps_non_bat_verbatim():
    """copy_client_file 对非 bat 文件按原样复制（保证 config.ini 等不被转码）。"""
    with tempfile.TemporaryDirectory() as tmp:  # 临时目录
        src = os.path.join(tmp, "config.ini")  # 构造一个 UTF-8 的 ini 源
        content = "[server]\nname = 授时服务器\n".encode("utf-8")  # UTF-8 内容
        open(src, "wb").write(content)  # 写入源文件
        dst = os.path.join(tmp, "config.ini.out")  # 目标文件
        br.copy_client_file(src, dst)  # 执行复制
        assert open(dst, "rb").read() == content, "非 bat 文件应逐字节原样复制"  # 字节必须一致
