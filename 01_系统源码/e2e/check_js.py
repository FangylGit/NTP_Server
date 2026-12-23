# -*- coding: utf-8 -*-
"""校验前端页面中所有 <script> 块的 JS 语法（用 node --check）。

为什么需要单独做这一步
----------------------
Python 侧的 py_compile 完全查不出前端语法错误；而前端一旦有语法错误，
整个面板会直接白屏，服务端日志却毫无异常 —— 属最难定位的一类故障。

变更说明（前端抽离之后）
------------------------
原本 JS 内嵌在 ntp_server.py 的 HTML 字符串里，只能先用正则从 Python 源码
抽取。现在前端已是 01_系统源码/frontend/*.html 真实文件，本脚本直接读取源文件即可：
抽取逻辑更简单，且检查的就是真正会被交付的页面内容（不再经过 Python 字符串
这一层转义）。
"""
import os  # 导入 os 模块供路径处理使用
import re  # 导入 re 模块供抽取 script 块使用
import subprocess  # 导入 subprocess 模块供调用 node 使用
import sys  # 导入 sys 模块供退出码使用

# 本脚本位于 01_系统源码/e2e/，向上两级即项目根
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FRONTEND_DIR = os.path.join(ROOT, "01_系统源码", "frontend")  # 前端源目录
CODE_DIR = os.path.join(ROOT, "01_系统源码")  # 代码目录

# 与 tools/embed_frontend.py 共用同一份 @include 解析器 —— 这是本门禁**必须**保留
# 的依赖：dashboard.html 的 JS 已按页面拆到 frontend/parts/ 下，若这里直接读原始
# 文件而不展开分部，跑的就是"只剩外壳"的残缺 JS，语法错误会全部漏网关门却全绿。
sys.path.insert(0, os.path.join(CODE_DIR, "tools"))
from frontend_parts import resolve_includes  # 就地展开 @include 分部
from node_locator import find_node  # node 定位的单一实现（tests/ 也共用）

# 找不到 node 时**直接抛错退出，绝不静默跳过**。
# 本门禁此前硬编码 `.../versions/22.22.2-3/node.exe`，托管 node 一升级该目录消失，
# 脚本就在第一条页面检查之前抛 FileNotFoundError —— 门禁从此失效且不留痕迹：
# 报错看着像"环境没装好"，构建链不会当成失败，前端语法错误一路绿灯放行。
# 详见 tools/node_locator.py 的模块文档。
NODE = find_node(required=True)
# 中间产物统一落到 build/ 下（可随时清空的纯临时目录），不污染 01_系统源码/
OUT_DIR = os.path.join(ROOT, "build", "_e2e_topo", "_jscheck")

# 需要检查的页面（与 tools/embed_frontend.py 的清单保持一致）
PAGES = ["activation.html", "login.html", "change_password.html", "dashboard.html"]


def main():
    if not os.path.isdir(FRONTEND_DIR):  # 条件判断：条件成立时执行
        print("[FAIL] 未找到前端源目录：%s" % FRONTEND_DIR)
        return 1
    os.makedirs(OUT_DIR, exist_ok=True)  # 确保中间产物目录存在

    total = 0  # script 块总数
    bad = 0  # 语法失败的块数
    for fn in PAGES:  # 遍历循环处理集合元素
        path = os.path.join(FRONTEND_DIR, fn)  # 页面路径
        if not os.path.isfile(path):  # 条件判断：条件成立时执行
            print("[FAIL] 缺少页面：%s" % fn)
            bad += 1  # 缺文件同样算失败
            continue
        with open(path, encoding="utf-8") as f:  # 显式 UTF-8：避免中文注释解码失败
            src = f.read()
        # 先展开分部再抽取脚本块，保证抽出到 parts/ 的 JS 同样受本门禁保护
        src = resolve_includes(src)
        blocks = re.findall(r"<script>(.*?)</script>", src, re.S)  # 非贪婪匹配每个 script 块
        print("%-24s %d 个 script 块" % (fn, len(blocks)))
        for i, b in enumerate(blocks):  # 遍历循环处理集合元素
            p = os.path.join(OUT_DIR, "%s_%d.js" % (fn.replace(".html", ""), i))  # 中间产物
            with open(p, "w", encoding="utf-8") as f:  # 使用上下文管理器自动管理资源
                f.write(b)  # 将配置写入文件
            r = subprocess.run([NODE, "--check", p], capture_output=True, text=True)  # 仅语法解析，不执行
            total += 1  # 计数
            if r.returncode != 0:  # 条件判断：条件成立时执行
                bad += 1  # 计数
                print("  [FAIL] %s block_%d (%d chars)" % (fn, i, len(b)))
                print((r.stderr or "").strip()[:1500])  # 打印 node 的报错定位
            else:  # 以上条件均不成立时执行
                print("  [OK]   %s block_%d (%d chars)" % (fn, i, len(b)))

    # 自检：一个块都没抽到说明抽取逻辑已失效，必须失败而不是静默通过
    if total == 0:  # 条件判断：条件成立时执行
        print("[FAIL] 未抽取到任何 script 块 —— 抽取逻辑可能已失效，请检查页面结构")
        return 1
    print("语法检查完成：%d 个块，%d 个失败" % (total, bad))
    return 1 if bad else 0  # 返回结果给调用方


if __name__ == "__main__":
    sys.exit(main())
