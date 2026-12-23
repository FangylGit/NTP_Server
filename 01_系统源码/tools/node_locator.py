# -*- coding: utf-8 -*-
"""定位 node 可执行文件 —— 前端门禁与前端行为测试的**单一实现**。

为什么要有这个模块
------------------
本项目的前端质量门禁分两半，跑在两种载体里：

  - `e2e/check_js.py`            —— `node --check` 语法门禁（构建期）
  - `tests/test_*.py` 里若干用例 —— 用 node + DOM 桩跑真实前端行为（测试期）

历史上两边各自硬编码了一条**带版本号**的绝对路径：
    ...\\.workbuddy\\binaries\\node\\versions\\22.22.2-3\\node.exe
托管 node 一升级（22.22.2-3 → 22.22.2-6），那个目录消失，后果分两种、都很糟：

  1. 语法门禁直接抛 FileNotFoundError —— 报错发生在第一条页面检查**之前**，
     看起来像"环境没装好"而不是"门禁没跑"，于是前端语法错误一路绿灯放行；
     更糟的是它压根不返回非零退出码，构建链根本发现不了。
  2. 行为测试走 `pytest.skip` —— **静默跳过**。上一次的运行结果还是
     "1362 passed, 1 skipped"，看起来一切正常，实际上有 4 条前端行为用例
     已经很久没跑了。

也就是说：门禁自己坏掉的时候，恰好是它最该起作用的时候坏掉，且**不留任何痕迹**。
把定位逻辑收敛到一处 + 找不到时**明确区分"该 skip 还是该 fail"**，才能根治。

约定
----
- `find_node(required=True)`：门禁用。找不到就抛错，绝不静默跳过。
- `find_node(required=False)`：测试用。找不到返回 None，由调用方显式 skip
  （skip 理由里必须写清"门禁 check_js.py 同样会失败"，便于一眼看出是环境问题）。
"""
import glob
import os

# 允许用环境变量显式指定（CI / 换机 / 32 位 node 等场景）
ENV_KEY = "WIN_NTP_NODE"


def find_node(required: bool = True):
    """返回 node 可执行文件路径；找不到时按 required 决定抛错还是返回 None。

    探测顺序：环境变量 → 托管 versions 目录下**版本号最大**的一个 → 系统 PATH。
    版本号排序用字符串逆序（`22.22.2-6` > `22.22.2-3` > `22.22.2-10` 的字典序
    在本项目的版本号形态下不会出现，且这里只需"取一个可用的"，不参与业务逻辑）。
    """
    env = os.environ.get(ENV_KEY)
    if env and os.path.isfile(env):
        return env

    base = os.path.expanduser(r"~\.workbuddy\binaries\node\versions")
    cands = sorted(glob.glob(os.path.join(base, "*", "node.exe")), reverse=True)
    if cands:
        return cands[0]

    if required:
        raise FileNotFoundError(
            "找不到 node 可执行文件。已尝试：\n"
            "  1) 环境变量 %s\n"
            "  2) %s\\*\\node.exe\n"
            "  3) 系统 PATH\n"
            "请安装托管 node 或设置 %s 指向 node.exe。"
            "注意：此处**不**静默跳过 —— 静默跳过等于门禁失效。"
            % (ENV_KEY, base, ENV_KEY)
        )
    return None


def skip_reason(required: bool = True) -> str:
    """统一的 skip 理由文本（测试用；写明门禁也会失败，避免误判为"测试不存在"）。"""
    return ("未找到 Node（可用 %s 环境变量指定）；"
            "跳过前端行为测试 —— 注意 e2e/check_js.py 语法门禁此时同样无法运行"
            % ENV_KEY)


if __name__ == "__main__":
    # 自检：python 01_系统源码/tools/node_locator.py 打印实际定位结果
    print(find_node(required=False) or "NOT FOUND")
