# -*- coding: utf-8 -*-
"""把 frontend/*.html 生成为可被 ntp_server.py import 的 Python 模块。

为什么这样做
------------
前端原本以 r\"\"\"...\"\"\" 形式内嵌在 ntp_server.py 里，带来三个实际问题：
  ① 整个页面的改动在 git diff 中是一大坨字符串，无法按行审阅前端变更；
  ② 编辑器对 Python 字符串不做 HTML/JS 高亮，语法错误只能靠额外的
     check_js.py 事后发现（面板白屏的根因之一）；
  ③ 近 3000 行前端与 Python 业务代码混在一处，定位任何一个面板元素
     都要先滚动数千行。
现在改为「开发期是真实 .html 文件 + 构建期生成 Python 模块」：
  - 前端可用编辑器、浏览器开发者工具、HTML/JS linter 直接处理；
  - git diff 按行呈现前端改动；
  - 交付形态**完全不变** —— 生成的模块与 ntp_server.py 一起被 PyInstaller
    打进同一个 exe，运行时依然零外部文件依赖。

用法
----
    python 01_系统源码/tools/embed_frontend.py          # 生成/更新 _frontend_gen.py
    python 01_系统源码/tools/embed_frontend.py --check   # 只校验是否同步（测试/构建关卡用）

退出码：0 = 成功或已同步；1 = 失败或不同步。
"""
import os  # 导入 os 模块供路径处理使用
import sys  # 导入 sys 模块供命令行参数与退出码使用

# 前端分部（parts）的解析器：必须与 check_js.py 共用同一份实现，否则拆出去的
# JS 会在浏览器跑得好好地、却悄悄脱离语法门禁（详见 frontend_parts 模块注释）。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # 让 tools/ 可被导入
from frontend_parts import read_page  # 读页面 + 展开 @include 分部

# 构建期压缩依赖（生成器自身使用，与生成文件里的 _gunzip 各用各的命名空间）。
import base64  # 导入 base64 模块，供前端资源压缩后编码
import gzip     # 导入 gzip 模块，供前端资源构建期压缩嵌入
import io       # 导入 io 模块，供内存缓冲区承载 gzip 输出


def _gz_b64(s):
    """把字符串做确定性 gzip 压缩（mtime=0、OS 字段固定）后 base64 编码。

    确定性很关键：本工具以「生成顺序固定、diff 稳定」为设计约束，若用默认 mtime
    会把当前时间打进 gzip 头，导致每次生成结果都不同、git diff 变成一坨噪声。
    这里固定两处 gzip 头：mtime=0 去掉时间戳；压缩后把第 10 字节(index=9)操作
    系统标识统一改写为 255(unknown)，屏蔽旧版 CPython 在 Windows 写 11、Linux
    写 3 的平台差异。

    注意：这只能保证 gzip **头部**稳定；deflate 压缩**数据流**在不同 zlib 实现
    （经典 zlib 与 zlib-ng）或不同版本之间并不保证逐字节相同——同一份前端在
    本机 Python 3.14(zlib-ng) 与 GitHub Linux 的 Python 3.12(经典 zlib) 下压出
    的字节就不同。因此 --check 比对的是**解压后的前端内容**（见 check_synced），
    而不是重新压缩出的 base64 文本；运行时 gzip.decompress 对各家压缩流都通用，
    已提交的 _frontend_gen.py 无需因生成机 zlib 实现不同而重新生成。
    """
    buf = io.BytesIO()  # 内存缓冲区，避免落盘
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:  # mtime=0 去时间戳，保证可复现
        gz.write(s.encode("utf-8"))  # 字符串以 UTF-8 写入压缩流
    raw = bytearray(buf.getvalue())  # 取出 gzip 字节流，准备改写头部 OS 字段
    raw[9] = 0xFF  # 第 10 字节（index=9）OS 标识固定为 255=unknown，屏蔽平台/解释器版本差异
    return base64.b64encode(bytes(raw)).decode("ascii")  # base64 成纯 ASCII，可直接塞进 Python 字面量

HERE = os.path.dirname(os.path.abspath(__file__))          # 01_系统源码/tools
CODE_DIR = os.path.dirname(HERE)                           # 代码
FRONTEND_DIR = os.path.join(CODE_DIR, "frontend")          # HTML 源目录
GEN_PATH = os.path.join(CODE_DIR, "_frontend_gen.py")      # 生成的模块

# 生成顺序固定，保证多次生成的 diff 稳定
PAGES = [
    ("ACTIVATION_HTML", "activation.html"),
    ("LOGIN_HTML", "login.html"),
    ("CHANGE_PASSWORD_HTML", "change_password.html"),
    ("DASHBOARD_HTML", "dashboard.html"),
]

# 非 HTML 的**下载资源**（校时脚本 / 说明文档），供登录页右下角免登录下载。
# 与 PAGES 的差异：这些是字节敏感的文件（Windows .bat 必须 CRLF 换行、内含反斜杠），
# 不能用 r\"\"\" 包裹（raw 字符串会把 \\r\\n 当成字面四字符、且结尾反斜杠有歧义），
# 改用 repr() 生成，逐字节保留换行与反斜杠。
# 结构：(生成常量名, 源文件名)。下载时呈现的文件名 = 源文件名。
ASSETS = [
    ("NTP_WINDOWS_SCRIPT", "set_ntp_windows.bat"),
    ("NTP_LINUX_SCRIPT", "set_ntp_linux.sh"),
    ("NTP_SETUP_GUIDE", "NTP校时设置说明.md"),
]

# 设计令牌的**唯一来源**。四个页面的 <style> 里各留一个占位符，构建期在此处
# 统一注入，从而消除"每页一份 :root、改一处漏三处"的隐患。
# 为什么放在构建期而不是运行期替换：本项目的交付形态是单文件 exe，
# 前端在构建期就被打平进 _frontend_gen.py；构建期注入可以让
# _frontend_gen.py 与令牌源**逐字节可校验**（--check 会一并比对），
# 令牌改了却忘记重新生成时，前端同步门禁会直接拦截。
TOKENS_PATH = os.path.join(os.path.dirname(CODE_DIR), "05_开发文档记录", "设计规范", "设计令牌.css")  # 项目根/05_开发文档记录/设计规范/设计令牌.css
TOKENS_PLACEHOLDER = "/*__DESIGN_TOKENS__*/"  # 四个页面中的注入占位符


def load_tokens_css():
    """读取设计令牌源文件全文（含 :root 色阶 + 语义令牌 + 动效降级媒体查询）。"""
    with open(TOKENS_PATH, encoding="utf-8", newline="") as f:  # newline="" 逐字节读取
        return f.read()  # 令牌 CSS 全文


HEADER = '''# -*- coding: utf-8 -*-
"""由 tools/embed_frontend.py 从 frontend/ 下的 *.html 与下载资源自动生成 —— 请勿手工编辑。

修改前端请编辑 01_系统源码/frontend/<页面>.html（或 .bat/.sh/.md 下载资源），然后运行：
    python 01_系统源码/tools/embed_frontend.py

本文件参与运行（ntp_server.py 在此 import 页面与资源常量），因此必须与
frontend/ 下的源文件保持同步 —— tests/test_frontend_sync.py 会强制校验。
"""
import base64  # 导入 base64，供 _gunzip 解码构建期压缩的前端资源
import gzip     # 导入 gzip，供前端资源运行时解压


def _gunzip(b64):
    """把构建期 gzip+base64 压缩的前端资源还原为字符串。

    为什么压缩：前端 HTML/CSS/JS 内嵌让本模块一度膨胀到数百 KB；构建期压缩、
    运行时一次性解压，磁盘与打包体积大幅缩小，而内容逐字节不变（功能零影响）。
    """
    return gzip.decompress(base64.b64decode(b64)).decode("utf-8")
'''


def collect_contents():
    """收集每个常量"应嵌入的最终文本"，返回 [(常量名, 文本内容), ...]（顺序固定）。

    页面：read_page 展开 @include 分部 → 校验占位符/三引号 → 注入设计令牌；
    下载资源：原样读取，.bat 统一规范化为 CRLF（cmd 对括号块/标签的要求）。
    build() 把这些内容压缩编码后写盘；check_synced() 把已生成模块解压后与此处
    的结果逐字比较。生成与校验共用同一收集口径，避免两套逻辑漂移。
    """
    items = []  # [(常量名, 最终文本)]
    tokens_block = load_tokens_css()  # 令牌块，四页共用同一份（单一来源）
    for name, fname in PAGES:  # 遍历循环处理集合元素
        # read_page 会先把 dashboard.html 里的 @include 分部（如系统配置五个二级分组、
        # 配置页脚本）在**内存里**拼回完整页面，因此这里的 content 与拆分前完全一致，
        # 生成的常量也随之逐字节不变 —— 交付形态零感知。
        content = read_page(fname)  # 页面原文（已展开分部）
        # 每页必须保留令牌占位符，否则该页会失去样式来源（显式失败优于静默降级）
        if TOKENS_PLACEHOLDER not in content:  # 条件判断：条件成立时执行
            raise SystemExit("[错误] %s 缺少设计令牌占位符 %s，请补上（每页必须接入单一令牌来源）"
                             % (fname, TOKENS_PLACEHOLDER))
        content = content.replace(TOKENS_PLACEHOLDER, tokens_block)  # 注入令牌
        # 用 r""" 包裹的三个前提条件，必须显式检查，否则生成出的是坏 Python
        if '"""' in content:  # 条件判断：条件成立时执行
            raise SystemExit("[错误] %s 内容含三引号，无法用 r\"\"\" 包裹" % fname)
        if content.endswith('"'):  # 条件判断：条件成立时执行
            raise SystemExit("[错误] %s 以双引号结尾，r\"\"\" 包裹会产生歧义" % fname)
        if "\\" in content and '"""' in content:  # 双保险：raw 字符串不能以奇数个反斜杠结尾
            raise SystemExit("[错误] %s 内容同时含反斜杠与三引号，请改用 repr() 生成" % fname)
        items.append((name, content))  # 收集页面最终文本

    for name, fname in ASSETS:  # 下载资源：用 repr() 逐字节嵌入
        path = os.path.join(FRONTEND_DIR, fname)  # 源文件路径
        with open(path, encoding="utf-8", newline="") as f:  # newline="" 保留原样换行
            content = f.read()  # 文件原文
        # Windows .bat 必须 CRLF 换行，否则 cmd 解析括号块 / 标签会出错；这里统一规范化，
        # 让源文件用 LF 还是 CRLF 保存都不影响最终下载得到的脚本。
        if fname.lower().endswith(".bat"):
            content = content.replace("\r\n", "\n").replace("\n", "\r\n")
        items.append((name, content))  # 收集下载资源最终文本
    return items


def build():
    """读入全部页面源文件，拼装出模块完整内容（压缩编码，供写盘）。"""
    parts = [HEADER]  # 文件头
    for name, content in collect_contents():  # 顺序固定，保证多次生成的 diff 稳定
        # 用 _gunzip(%r) 嵌入：构建期 gzip+base64 压缩，运行时解压，内容逐字节不变。
        parts.append('\n%s = _gunzip(%r)\n' % (name, _gz_b64(content)))
    return "".join(parts)  # 返回结果给调用方


def check_synced():
    """校验已生成模块里各常量**解压后的内容**与源文件一致，返回进程退出码（0/1）。

    为什么不直接比较 build() 重新生成的整文件文本：build() 里的 base64 来自 gzip
    压缩，而 deflate 字节流随 zlib 实现/版本（经典 zlib vs zlib-ng）变化，同一份源
    在不同机器上会压出不同字节，造成"内容明明一致、跨平台 CI 却报不同步"的误报。
    这里改为 import 已生成模块（模块导入时各常量已由 _gunzip 解压为字符串），把得到
    的文本与 collect_contents() 的期望结果逐一比较 —— 只校验门禁真正关心的前端内容，
    且对任意 zlib 实现/Python 版本稳定。
    """
    if not os.path.exists(GEN_PATH):  # 生成文件缺失
        print("[不同步] 未找到生成模块 _frontend_gen.py。")
        print("         修复：python 01_系统源码/tools/embed_frontend.py")
        return 1
    if CODE_DIR not in sys.path:  # 确保能 import 到源码目录下的 _frontend_gen
        sys.path.insert(0, CODE_DIR)
    try:
        import _frontend_gen as gen  # 导入即执行 _gunzip，直接拿到解压后的前端文本
    except Exception as exc:  # 生成文件存在但损坏/无法导入
        print("[错误] 无法导入 _frontend_gen.py：%s" % exc)
        print("         修复：python 01_系统源码/tools/embed_frontend.py")
        return 1

    mismatched = []  # 内容不一致（或缺失）的常量名
    for name, expected in collect_contents():  # 与生成/写盘共用同一收集口径
        actual = getattr(gen, name, None)  # 已生成模块中的实际（解压后）内容
        if not isinstance(actual, str) or actual != expected:
            mismatched.append(name)
    if mismatched:  # 任一常量缺失或内容不同
        print("[不同步] _frontend_gen.py 中以下常量与 frontend/ 源不一致：%s"
              % "、".join(mismatched))
        print("         修复：python 01_系统源码/tools/embed_frontend.py")
        return 1
    print("[OK] _frontend_gen.py 与 frontend/*.html 内容一致（%d 个常量）。"
          % (len(PAGES) + len(ASSETS)))
    return 0


def main():
    """生成或校验。--check 只校验不写入，供测试与构建关卡使用。"""
    check_only = "--check" in sys.argv  # 是否仅校验
    if check_only:  # 校验模式：比较解压后的前端内容（跨 zlib 实现稳定），不写盘
        return check_synced()

    new = build()  # 由源文件构建出的内容
    old = None  # 现有生成文件内容
    if os.path.exists(GEN_PATH):  # 条件判断：条件成立时执行
        with open(GEN_PATH, encoding="utf-8", newline="") as f:
            old = f.read()  # 读取现有内容

    if old == new:  # 条件判断：条件成立时执行
        print("[跳过] 内容无变化，_frontend_gen.py 已是最新（%d 字节）。" % len(new))
        return 0  # 无需写入

    with open(GEN_PATH, "w", encoding="utf-8", newline="") as f:  # 使用上下文管理器自动管理资源
        f.write(new)  # 将配置写入文件
    print("[OK] 已生成 _frontend_gen.py（%d 字节，%d 页面 + %d 下载资源）。"
          % (len(new), len(PAGES), len(ASSETS)))
    return 0  # 返回结果给调用方


if __name__ == "__main__":
    sys.exit(main())
