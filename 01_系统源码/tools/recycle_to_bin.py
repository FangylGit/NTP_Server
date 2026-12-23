# -*- coding: utf-8 -*-
"""把路径清单送进 Windows 回收站（可恢复），而不是永久删除。

为什么不用 rm / PowerShell：
- 本项目路径含中文，写 .ps1/.bat 会因编码问题弄乱文件名；
- 回收站可恢复，误删有退路（符合"弃用而非销毁"的整理原则）。

用法：
    python 01_系统源码/tools/recycle_to_bin.py <清单文件>            # 预演，只打印
    python 01_系统源码/tools/recycle_to_bin.py <清单文件> --apply    # 真正送入回收站

清单文件为 UTF-8 编码，每行一个路径（相对/绝对均可），`#` 开头为注释，空行忽略。

常见失败与排查（实测经验，返回码 124 = DE_INVALIDFILES）：
  1. 目录被进程占用 —— 最隐蔽的一种。例如残留的源码模式测试实例
     `python.exe -u ntp_server.py --test` 以 `01_系统源码/` 为工作目录运行，
     会持续持有 `logs/ntp_stats.db-wal` 句柄，导致 `01_系统源码/logs` 既删不掉也改不了名
     （重命名会报 WinError 5 拒绝访问）。用 `wmic process where "ProcessId=<pid>"
     get CommandLine` 定位并结束该进程后即可回收。
  2. 只读属性 —— SHFileOperation 遇到只读项会直接返回 124。本工具会在回收前
     自动递归清除只读属性。
  3. 路径过长（本工具未启用长路径前缀，超 260 字符的路径需先缩短）。
"""
import ctypes
import os
import stat
import sys
from ctypes import wintypes

FO_DELETE = 3  # Shell 文件操作：删除
FOF_SILENT = 0x0004  # 不显示进度条
FOF_NOCONFIRMATION = 0x0010  # 不再弹确认框（前面已人工确认过清单）
FOF_ALLOWUNDO = 0x0040  # 关键标志：可撤销 → 进回收站而非永久删除
FOF_NOERRORUI = 0x0400  # 不弹错误对话框，错误由返回值判断


def clear_readonly(path):
    """递归清除只读属性，返回被清除的项数。

    必要性：SHFileOperationW 只要遇到一个只读文件或目录，整批就会返回
    124(DE_INVALIDFILES) 而全部不删 —— 表现为"什么都没发生"，极难排查。
    本工具曾在 01_系统源码/logs 上真实踩到该问题。
    """
    cleared = 0  # 计数器

    def _clear_one(p):
        """清除单个路径的只读位（失败不中断，交由回收结果判断）。"""
        nonlocal cleared
        try:
            mode = os.stat(p).st_mode  # 读取当前权限位
            if not (mode & stat.S_IWUSR):  # 缺少属主写权限即视为只读
                os.chmod(p, mode | stat.S_IWUSR)  # 补上写权限
                cleared += 1
        except OSError:
            pass  # 权限不足等情形交由后续回收流程报错

    if os.path.isdir(path):  # 目录需递归处理内部项（先内后外）
        for root, dirs, files in os.walk(path):
            for name in dirs + files:
                _clear_one(os.path.join(root, name))
    _clear_one(path)  # 最后处理自身
    return cleared


class SHFILEOPSTRUCTW(ctypes.Structure):
    """Win32 SHFileOperationW 的结构体（字段顺序/对齐必须与 SDK 一致）。"""

    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def recycle(paths):
    """调用 Shell 的 SHFileOperationW，把若干路径送进回收站。

    返回 (返回码, 是否被中止)。返回码 0 表示成功。
    """
    # Shell API 要求：绝对路径、反斜杠分隔、每个路径以 \0 结尾、整体再补一个 \0
    norm = [os.path.abspath(p).rstrip("\\") for p in paths]  # 规范化，去掉结尾反斜杠
    for p in norm:  # 先清只读属性，否则 SHFileOperation 会整批失败
        if os.path.exists(p):
            clear_readonly(p)
    buf = "\0".join(norm) + "\0\0"
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = buf
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT
    fn = ctypes.windll.shell32.SHFileOperationW
    fn.argtypes = [ctypes.POINTER(SHFILEOPSTRUCTW)]
    fn.restype = ctypes.c_int
    rc = fn(ctypes.byref(op))
    return rc, bool(op.fAnyOperationsAborted)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    listfile = sys.argv[1]
    do_apply = "--apply" in sys.argv

    with open(listfile, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f]

    items = [ln for ln in lines if ln and not ln.startswith("#")]

    exist, missing = [], []
    total = 0
    for p in items:
        if os.path.exists(p):
            exist.append(p)
            if os.path.isdir(p):
                for root, _dirs, files in os.walk(p):
                    for fn_ in files:
                        try:
                            total += os.path.getsize(os.path.join(root, fn_))
                        except OSError:
                            pass
        else:
            missing.append(p)

    for p in exist:
        kind = "目录" if os.path.isdir(p) else "文件"
        print("  [将清理·%s] %s" % (kind, p))
    for p in missing:
        print("  [跳过·已不存在] %s" % p)

    print("\n合计 %d 项，约 %.1f MB" % (len(exist), total / 1024.0 / 1024.0))

    if not do_apply:
        print("[预演] 未执行任何删除。加 --apply 才会送入回收站。")
        return 0
    if not exist:
        print("[执行] 无可清理项。")
        return 0

    # 小批量执行：每批最多 8 项，批内全部成功后校验确实已消失，再进入下一批。
    # 任一批整批失败时改为逐项重试 —— 实测整批返回 124 往往只因其中一项被占用
    # 或属性异常（例如残留实例占住 01_系统源码/logs），逐项执行能让"能删的先删掉"，
    # 同时把真正的失败项精确定位出来，而不是整批一起放弃。
    BATCH = 8
    done = 0
    failed_all = []
    for i in range(0, len(exist), BATCH):
        chunk = exist[i:i + BATCH]
        rc, aborted = recycle(chunk)
        batch_ok = (rc == 0 and not aborted
                    and not [p for p in chunk if os.path.exists(p)])
        if not batch_ok:
            print("[执行] 第 %d 批整批未通过（返回码=%d），改为逐项重试："
                  % (i // BATCH + 1, rc))
            still = []
            for p in chunk:
                if not os.path.exists(p):  # 该项在整批操作里其实已被删掉
                    continue
                rc1, ab1 = recycle([p])
                if not (rc1 == 0 and not ab1 and not os.path.exists(p)):
                    still.append(p)
                    print("    [失败] %s（返回码=%d）" % (p, rc1))
            if still:  # 逐项仍失败：记录并给出排查方向，继续处理后续批次
                failed_all.extend(still)
                print("    [提示] 返回码 124 = DE_INVALIDFILES，常见原因：")
                print("           1) 目录/文件被进程占用 —— 例如残留的源码模式测试实例")
                print("              `python.exe -u ntp_server.py --test` 会占住 01_系统源码/logs，")
                print("              用 wmic process where \"ProcessId=<pid>\" get CommandLine 定位；")
                print("           2) 只读属性（本工具已自动清除，仍失败请检查权限）；")
                print("           3) 路径超过 260 字符。")
                continue
        done += len([p for p in chunk if not os.path.exists(p)])  # 累计已消失项
        print("[执行] 第 %d 批完成（累计 %d/%d）" % (i // BATCH + 1, done, len(exist)))

    if failed_all:
        print("[执行] 仍有 %d 项未能回收，请按上面提示排查后重跑：" % len(failed_all))
        for p in failed_all:
            print("    " + p)
        return 1
    print("[执行] 全部 %d 项已送入回收站（可在回收站还原）。" % done)
    return 0


if __name__ == "__main__":
    sys.exit(main())
