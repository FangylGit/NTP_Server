# -*- coding: utf-8 -*-
"""前端分部（parts）包含关系的单一解析实现。

为什么单独成模块
----------------
dashboard.html 里的「系统配置」面板一度超过 420 行，与其余十余个 tab 挤在同一个
文件里，改一个配置项要在 295 KB 文本中定位。现在把每个二级分组的标记与脚本拆到
frontend/parts/ 下的独立文件，主页面只留一行包含指令。

关键在于：**include 的解析必须由构建期（生成 _frontend_gen.py）与门禁期
（check_js 语法检查）共用同一份实现**。若各自实现一遍，一旦出现分歧，抽出到
parts/ 的 JS 就会悄悄脱离语法门禁 —— 这类「门禁不知道自己已经失效」的静默退化
比语法错误本身更难发现（历史上 cgi 模块随 Python 3.13 移除那次事故即同型）。

两种包含书写形式，分别适配所在区块的语法：
  HTML 区块：  <!--@include parts/cfg-basic.html-->
  JS 区块：    /*@include parts/cfg-script.js*/
两者都必须独占一整行 —— 整行替换才能保证拼接结果与原单文件**逐字节一致**。

用法（给其他工具调用）：
    from frontend_parts import read_page        # 读页面并解析 include
    from frontend_parts import resolve_includes # 就地解析一段文本
退出/异常：缺 parts 文件时显式抛错，绝不静默跳过（部分前端丢失比报错更隐蔽）。
"""
import os  # 导入 os 模块供路径处理使用
import re  # 导入 re 模块供包含指令匹配使用

HERE = os.path.dirname(os.path.abspath(__file__))          # 01_系统源码/tools
CODE_DIR = os.path.dirname(HERE)                           # 代码
FRONTEND_DIR = os.path.join(CODE_DIR, "frontend")          # 前端源目录
PARTS_DIR = os.path.join(FRONTEND_DIR, "parts")            # 分部目录

# 整行匹配：行首可有缩进，行尾回车一并消费；替换体（part 文件）自带结尾换行，
# 因此拼接结果与拆分前的原始文本逐字节等价。
_INCLUDE_RE = re.compile(
    r"^[ \t]*(?:<!--@include\s+([\w./\-]+)\s*-->|/\*@include\s+([\w./\-]+)\s*\*/)[ \t]*\n",
    re.M,
)


def _part_path(name):
    """把包含指令里的相对名解析为 parts/ 下的绝对路径。"""
    return os.path.join(PARTS_DIR, os.path.basename(name))  # 只允许取文件名，防路径穿越


def resolve_includes(text):
    """就地展开文本中的全部包含指令，返回展开后的文本（可递归，支持二级拆分）。"""
    def _repl(m):  # 闭包：读 part 文件原文替换掉整行指令
        name = m.group(1) or m.group(2)  # HTML 形式或 JS 形式二选一
        path = _part_path(name)  # 分部文件路径
        if not os.path.isfile(path):  # 条件判断：条件成立时执行
            raise SystemExit("[错误] 缺少前端分部文件：%s（主页面引用了它）" % path)
        # newline="" 逐字节读取，避免 LF/CRLF 被翻译破坏一致性
        with open(path, encoding="utf-8", newline="") as f:  # 使用上下文管理器自动管理资源
            body = f.read()  # 分部原文（自带结尾换行）
        return body  # 返回结果给调用方

    prev = None  # 上一轮结果，用于循环检测
    cur = text  # 当前文本
    while prev != cur:  # 有变化才继续（支持 part 里再嵌 part）
        prev = cur  # 记录上一轮
        cur = _INCLUDE_RE.sub(_repl, cur)  # 执行一轮替换
    return cur  # 返回结果给调用方


def read_page(filename):
    """读取 frontend/ 下某个页面并展开分部，返回最终文本（构建期与门禁期共用）。"""
    path = os.path.join(FRONTEND_DIR, filename)  # 页面路径
    with open(path, encoding="utf-8", newline="") as f:  # 逐字节读取
        src = f.read()  # 页面原文（含包含指令）
    return resolve_includes(src)  # 展开后返回
