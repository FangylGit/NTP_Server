# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】把表格变成可下载文件
# ======================================================================
# 面板上点"导出 CSV"时，先把一堆行数据交给这里的 to_csv，得到能直接
# 发给浏览器的文件内容。
# 大致流程：逐行写进一个临时表格 → 转成文本 → 前面加一小段 Excel 认识的
# 标记（BOM）→ 返回。
# 关键判断：默认加这个标记，因为不加的话中文在 Excel 里会显示成乱码，
# 现场会以为导出功能坏了；调用方明确说不要时才不加。
# ======================================================================
"""CSV 字节流生成（单一数据源）：所有导出共用同一套「UTF-8 BOM + csv.writer」约定。

为什么集中：审计 / 告警 / 报表三处后端导出，历史上各自手抄
`import csv; StringIO; csv.writer; return b"\xef\xbb\xbf" + ...encode("utf-8)"，
BOM 约定散在多处，将来改一处必漏其它。这里收口为唯一实现。

本模块是**纯工具**，不 `import ntp_server`（无 `ns` 依赖），故不进 DOMAIN_MODULES，
只在 build_release.py 的 EXE_SOURCE_FILES["ntp_server"] 登记（与 ziputil.py 同列）。
"""
import csv
import io


# ----------------------------------------------------------------------
# 给新手：rows 是一行行的表格数据，bom 控制要不要加 Excel 需要的中文标记。
# 最后那行 return 是个二选一：bom 为真就在内容前拼上标记，否则原样返回。
# ----------------------------------------------------------------------
def to_csv(rows, *, bom: bool = True) -> bytes:
    """把「行列表」序列化为 UTF-8 CSV 字节流。

    :param rows: 可迭代，每个元素是一行；每行是 list/tuple，元素可为任意类型
                 （csv.writer 会自行 str() 并按需做引号转义，无需调用方预转义）。
    :param bom: 是否带 UTF-8 BOM（默认带）。不带 BOM 的 UTF-8 CSV 在 Excel 中
                中文会乱码，现场会误判"导出坏了"—— 除非调用方明确不需要才关。
    :return: bytes，可直接作为 HTTP 响应体（Content-Type: text/csv; charset=utf-8）
    """
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerows(rows)
    data = buf.getvalue().encode("utf-8")
    return b"\xef\xbb\xbf" + data if bom else data
