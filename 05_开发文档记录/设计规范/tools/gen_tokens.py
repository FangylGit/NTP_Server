# -*- coding: utf-8 -*-
"""设计令牌生成与校验工具（设计规范配套，开发期脚本，不参与交付）。

【这个脚本解决什么问题】
设计令牌如果靠"手调颜色 + 肉眼看"，会出两个必然的坑：
  1. 同一套色阶里，浅色的间距看起来不均匀（HSL 不是感知均匀的：50% 的黄色看着很亮，
     50% 的蓝色却发暗）—— 于是"同为主色 100/500/900"，实际观感却是三种不同的颜色；
  2. 文字色与底色的对比度靠眼睛判断，必然有若干组合不达 WCAG AA —— 现场强光下的
     工控屏尤其明显，而这类问题**开发期看不出来、交付后才被投诉**。

因此本脚本做三件事：
  ① 用 **OKLCH**（感知均匀色彩空间）推导色阶，保证"等步长 = 等观感差"；
  ② 把推导结果**转成 hex** 输出 —— 这是刻意的：OKLCH 语法需要 Chrome 111+，
     而现场机器上跑的可能是不受控的老浏览器，直接上线会整片颜色失效。hex 全兼容。
  ③ 对**每一组实际会用到的"文字/底色"配对**计算 WCAG 对比度并判定 AA 是否达标，
     不达标就直接在输出里标红（FAIL），逼迫在交付前就修掉。

【用法】
    python 设计规范/tools/gen_tokens.py            # 打印令牌表 + 对比度体检
    python 设计规范/tools/gen_tokens.py --css      # 额外输出可直接粘贴的 CSS 文本

【为什么不用第三方库】
本脚本要能在任何 Python 解释器下跑（包括没装任何包的构建机），故 OKLab 转换全部手写，
只依赖标准库。转换公式取自 OKLab 原始论文（Björn Ottosson, 2020）。
"""
import argparse  # 命令行参数解析（--css 开关）
import math      # 幂运算：sRGB 的 gamma 曲线是 2.4 次幂，必须用浮点幂


# ==========================================================================
# 一、sRGB <-> OKLab <-> OKLCH 转换（全部手写，只依赖标准库）
# ==========================================================================
# 为什么要走 OKLab 而不是直接在 sRGB 上调亮度：
#   sRGB 的 R/G/B 三个通道对"人眼感知亮度"的贡献并不相等（绿最亮、蓝最暗），
#   所以直接同比例改 RGB 数值，得到的亮度变化和视觉效果完全不成比例。
#   OKLab 先把颜色拆成 亮度(L) + 两个色度轴(a/b)，在这个空间里等步长改 L，
#   视觉效果才是等步长的 —— 这正是设计令牌需要的"可预测"。

def srgb_to_linear(c):
    """sRGB 分量(0~1) → 线性光分量(0~1)。

    显示器为了补偿人眼对暗部更敏感，存储时做了 gamma 压缩；做色彩计算前必须还原，
    否则算出来的亮度是错的。阈值 0.04045 与指数 2.4 是 sRGB 标准规定值。
    """
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def linear_to_srgb(c):
    """线性光分量(0~1) → sRGB 分量(0~1)，上式的逆运算（用于回写 hex）。"""
    return c * 12.92 if c <= 0.0031308 else 1.055 * (c ** (1 / 2.4)) - 0.055


def hex_to_rgb(h):
    """'#rrggbb' → (r, g, b)，每个分量 0~255 整数。"""
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def rgb_to_hex(rgb):
    """(r, g, b) 0~255 → '#rrggbb'（顺带把浮点四舍五入并夹到合法区间）。"""
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(round(v)))) for v in rgb)


def hex_to_oklab(h):
    """hex → (L, a, b) OKLab 坐标。系数为 OKLab 论文给出的标准矩阵。"""
    r, g, b = (srgb_to_linear(v / 255) for v in hex_to_rgb(h))

    # 第一步：线性 sRGB → LMS（长/中/短波锥体响应）近似
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b

    # 第二步：开立方（模拟锥体响应的非线性压缩）
    l_, m_, s_ = (math.copysign(abs(v) ** (1 / 3), v) for v in (l, m, s))

    # 第三步：LMS' → OKLab
    return (
        0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
        1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
        0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_,
    )


def oklab_to_hex(L, a, b):
    """(L, a, b) OKLab → hex。超出 sRGB 色域时自动降彩度，直到能表示为止。

    为什么必须做色域映射：OKLCH 能定义出 sRGB 显示器根本显示不出来的高彩度颜色，
    直接按公式转回 RGB 会得到小于 0 或大于 255 的分量，被夹断后就变成另一种颜色
    （通常是"糊掉"的深色），设计令牌会因此与预期完全不符。
    """
    def to_rgb(L, a, b):
        l_ = L + 0.3963377774 * a + 0.2158037573 * b
        m_ = L - 0.1055613458 * a - 0.0638541728 * b
        s_ = L - 0.0894841775 * a - 1.2914855480 * b
        l, m, s = l_ ** 3, m_ ** 3, s_ ** 3
        return (
            +4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
            -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
            -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s,
        )

    lin = to_rgb(L, a, b)
    if all(-1e-4 <= v <= 1.0001 for v in lin):          # 在色域内：直接转
        return rgb_to_hex([linear_to_srgb(v) * 255 for v in lin])

    # 超出色域：二分降低彩度（保持色相与明度不变），找到刚好能表示的最大彩度。
    # 保持明度是关键 —— 明度一旦被夹断，整个色阶的"均匀步长"就破坏了。
    chroma = math.hypot(a, b)
    hue = math.atan2(b, a)
    lo, hi = 0.0, chroma
    for _ in range(24):                                  # 24 次二分足够收敛到 1/1600 万精度
        mid = (lo + hi) / 2
        lin = to_rgb(L, mid * math.cos(hue), mid * math.sin(hue))
        if all(-1e-4 <= v <= 1.0001 for v in lin):
            lo = mid
        else:
            hi = mid
    lin = to_rgb(L, lo * math.cos(hue), lo * math.sin(hue))
    return rgb_to_hex([linear_to_srgb(max(0.0, min(1.0, v))) * 255 for v in lin])


def hex_to_oklch(h):
    """hex → (L, C, h)：L=明度 0~1，C=彩度，h=色相角度。"""
    L, a, b = hex_to_oklab(h)
    return (L, math.hypot(a, b), math.degrees(math.atan2(b, a)) % 360)


def oklch_to_hex(L, C, h):
    """(L, C, h) → hex（内部自动做色域映射）。"""
    rad = math.radians(h)
    return oklab_to_hex(L, C * math.cos(rad), C * math.sin(rad))


# ==========================================================================
# 二、WCAG 对比度计算（用于自动体检，不靠眼睛判断）
# ==========================================================================
def rel_luminance(hex_color):
    """按 WCAG 定义计算相对亮度：线性化后按 0.2126/0.7152/0.0722 加权。

    权重差异很大（绿 0.7152、蓝仅 0.0722）—— 这就是"蓝色文字比绿色文字更难看清"
    的数学根源，也是为什么不能凭直觉给蓝色系选文字色。
    """
    r, g, b = (srgb_to_linear(v / 255) for v in hex_to_rgb(hex_color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(fg, bg):
    """两色 WCAG 对比度，返回 (1, 21) 区间的比值；4.5 为正文 AA，3.0 为大字/控件 AA。"""
    a, b = rel_luminance(fg), rel_luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


# ==========================================================================
# 三、本项目实际使用的配色常量（品牌锚点来自现有交付物，不另起炉灶）
# ==========================================================================
# 为什么锚定 #2f6df6：它是现有面板与客户端**唯一已经统一**的颜色（两端都在用）。
# 全新设计如果连品牌主色都换掉，等于让老用户重新学习一遍界面 —— 收益小、风险大。
# 故本次"精修升级"= 保留主色锚点，把散落的其余颜色收敛成体系。
BRAND_BLUE = "#2f6df6"   # 品牌主蓝（现有面板 --accent 与客户端 COL_BTN 同值）
BRAND_HUE = hex_to_oklch(BRAND_BLUE)[2]   # 取主色色相角，作为全部中性色的"染色方向"


def scale(hue, chroma_peak, light_levels, chroma_curve=None):
    """按给定明度档位生成一条色阶。

    hue          : 色相角（同一族颜色共用一个色相，保证"是一家人"）
    chroma_peak  : 该色相在中间明度处的最大彩度
    light_levels : {档位名: 明度} 的字典
    chroma_curve : 可选，(明度) -> 彩度系数 0~1 的函数。

    默认彩度曲线的设计依据（这是避免"俗气配色"的关键）：
      **越靠近白或黑，彩度必须越低**。极端明度下维持高彩度会显得刺眼、荧光、廉价，
      而人眼在这种组合下也更容易疲劳 —— 现场长时间盯屏尤其受不了。
      故用抛物线削峰：中间明度给满彩度，两端收窄到约 40%。
    """
    out = {}
    for name, L in light_levels.items():
        if chroma_curve is not None:
            f = chroma_curve(L)
        else:
            f = 1.0 - 0.6 * ((L - 0.58) / 0.58) ** 2   # 峰值在 L≈0.58，两端降到 ~0.4
        out[name] = oklch_to_hex(L, max(0.0, chroma_peak * f), hue)
    return out


def build_palette():
    """生成完整调色板，返回 {'primitive': {...}, 'semantic': {...}}。

    分两层是刻意的（令牌分层）：
      原始层(primitive) 只描述"是什么颜色"（blue-500），永不在业务代码里直接引用；
      语义层(semantic)   描述"用来干什么"（--color-primary = blue-500），
      业务样式只引用语义层 —— 将来换品牌色，只改语义层的映射，几百处引用一处不动。
    """
    # --- 主色阶：9 档，500 档**精确等于现有品牌蓝 #2f6df6** ---
    # 明度 0.5771 与彩度 0.2153 是从 #2f6df6 反解出来的（见本文件 __main__ 里的打印），
    # 刻意让 500 档锁死在这个值上：实测"白字 on #2f6df6 = 4.53:1"**本来就达标**，
    # 所以主按钮完全不必改色 —— 本次精修不动品牌锚点，只收敛其余散落的颜色。
    # （第一版把 500 档的 L 设成 0.585，生成 #3c73ea，白字对比度掉到 4.35 就不达标了；
    #   这也说明**明度差 0.008 就足以让配色从合规变不合规**，必须实测而非目测。）
    blue = scale(BRAND_HUE, 0.2153, {
        "50": 0.975, "100": 0.940, "200": 0.884, "300": 0.792,
        "400": 0.684, "500": 0.5771, "600": 0.510, "700": 0.436, "800": 0.368,
    })

    # --- 中性阶：**带品牌蓝的极微染色**（chroma≈0.008）---
    # 为什么不用纯灰：纯灰(#808080 系)在大面积使用时显得"死"、像没做完的设计；
    # 掺入 0.008 的蓝，肉眼几乎说不出哪里不同，但整个界面会与主色产生潜意识的一致感。
    # 这正是"专业工具"与"能跑就行的内部页面"在观感上的主要差别之一。
    neutral = {}
    for name, L in {
        "0": 1.000, "25": 0.988, "50": 0.972, "100": 0.950, "200": 0.918,
        "300": 0.868, "400": 0.752, "500": 0.618, "600": 0.518,
        "700": 0.428, "800": 0.318, "900": 0.232, "950": 0.168,
    }.items():
        c = 0.0 if name in ("0",) else 0.008 + (0.004 if 200 <= int(name) <= 400 else 0.0)
        neutral[name] = oklch_to_hex(L, c, BRAND_HUE)

    # --- 语义色：成功/告警/危险/信息 ---
    # 色相选择依据：成功=绿(约 155°)、告警=橙黄(约 78°)、危险=红(约 26°)、
    # 信息=沿用品牌蓝。这四个色相彼此在色相环上相距足够远，
    # 保证**红绿色盲**(约 8% 男性)也能靠明度与位置区分 —— 因此界面上
    # 绝不允许只靠颜色表达状态，必须同时有文字或图标（详见规范"状态三要素"）。
    #
    # 各档的 L 值是**按实测反推**出来的，不是随手取的整数。关键约束是：
    #   同一语义族里，"文字档"必须在**自身浅底**与**白底**上都过 4.5:1。
    #   这里有个反直觉的点 —— 把文字放到**与它同色相**的浅底上，对比度会比放白底更低
    #   （底色也带上了同方向色度，压缩了两者的亮度差）。
    #   实测：成功色 600 档 #15884f 在白底 4.50 达标，放到成功浅底 #d7ffe3 上只剩 4.27 不达标。
    #   故统一取该族**最深的一档**承载文字：深浅由实测卡死，不靠目测挑。
    #
    # 【v1.5.0 修正：三态必须在灰度下可区分】
    #   原取值下三个"标记档"的相对亮度是 成功 67.8 / 告警 72.9 / 危险 46.0（灰度 0~255），
    #   成功与告警只差 5 —— 把界面转灰度后，8px 状态点里「正常」和「告警」几乎同色，
    #   违反规范 §6.2 强制条款。反解（见下方 check_grayscale_separation 的门禁）后：
    #     标记档 67.8 / 52.5 / 33.9（间距 15.2、18.7，达标）
    #     文字档 28.2 / 40.0 / 15.9（间距 12.3、11.8，达标）
    #   取值原则是"总偏移最小"：**最常用的"正常"绿一两未动**，只把告警/危险往深里压一点。
    #   文字档只微调（#845b00→#936600、#981c1e→#8e1217），避免为了灰度差牺牲色相识别度。
    success = scale(155, 0.13, {"50": 0.972, "100": 0.940, "600": 0.628, "700": 0.468})
    warning = scale(78, 0.135, {"50": 0.976, "100": 0.944, "600": 0.5944, "700": 0.5424})
    danger = scale(26, 0.165, {"50": 0.972, "100": 0.938, "600": 0.5299, "700": 0.4170})
    info = dict(blue)   # 信息色直接复用主色阶（信息态不需要独立色相）

    return {"primitive": {"blue": blue, "neutral": neutral, "success": success,
                          "warning": warning, "danger": danger, "info": info}}


def build_semantic(p):
    """把原始色阶映射为语义令牌（业务样式只引用这一层）。

    命名后缀是刻意的，用错后缀是这类体系里最常见的返工原因：
      （无后缀）  承载**文字**，一律取该族最深档（保证在任何底色上都过 4.5:1）
      -mark      用于**状态点、图标、进度条**等非文字标记，取中间档（鲜艳、够醒目，
                 且在白底上仍过 3:1 的控件级要求）
      -soft      用作**浅色底**（徽章、告警条、选中项底色）
    """
    n, b = p["primitive"]["neutral"], p["primitive"]["blue"]
    s, w, d = p["primitive"]["success"], p["primitive"]["warning"], p["primitive"]["danger"]
    return {
        # 文字（四档，覆盖"主要/次要/弱化/禁用"四种信息层级）
        "text-primary": n["900"],       # 正文与标题：对比度最高
        "text-secondary": n["700"],     # 次要说明文字
        "text-muted": n["600"],         # 弱化文字（表头、单位）—— 仍需达 4.5:1
        "text-disabled": n["400"],      # 禁用态（不承载信息，允许低于 AA）
        "text-inverse": n["0"],         # 深底上的文字
        # 背景与表面（三级抬升，用"更亮"而非"阴影"表达层级）
        "surface-base": n["50"],        # 页面底
        "surface-card": n["0"],         # 卡片
        "surface-sunken": n["100"],     # 凹陷区（表头、代码块）
        "surface-hover": n["100"],      # 悬停
        # 描边分**两类**——这是本体系里最容易被合并、又最不该合并的一组：
        #   border         分隔线/表格线，纯装饰，不承载"这里有个控件"的信息，
        #                  因此**不适用** WCAG 的 3:1 要求，取得浅一些可显著降低视觉噪音；
        #   border-control 输入框/下拉框的轮廓，**是**识别控件的必要视觉信息，
        #                  必须过 3:1，故取值明显更深（实测 3.44:1）。
        # 全站统一用 border 画分隔线、只有表单控件才用 border-control。
        "border": n["200"],             # 分隔线（装饰性，不要求 3:1）
        "border-control": n["500"],     # 控件轮廓（功能性，实测 3.44:1 达标）
        # 品牌与交互
        # 这里刻意把"品牌色"拆成两个用途，原因是一条实测结论：
        #   **文字吃色比色块更狠** —— 同样一个 #2f6df6，当作实心按钮的底色时白字有 4.53:1（达标），
        #   但当作**正文大小的链接文字**放到页面底色 #f3f6fb 上只有 4.18:1（不达标）。
        #   根源是文字笔画细、覆盖面积小，视觉上比实心色块更容易"糊"进底色；
        #   而且页面底本身带了一点蓝，进一步压缩了亮度差。
        # 所以拆成两个令牌，各自干各自最擅长的事，而不是为了一个用不好的地方去改品牌色：
        #   primary → 色块/填充（按钮底、进度条、焦点环、图标、大号数字）
        #   link    → 正文大小的品牌色文字（链接、可点击文字），取更深一档留出余量
        "primary": b["500"],            # = 现有品牌蓝 #2f6df6（白字实测 4.53:1 达标）
        "primary-hover": b["600"],      # 悬停加深
        "primary-active": b["700"],     # 按下再加深
        "primary-soft": b["50"],        # 选中项背景
        "on-primary": n["0"],           # 主色底上的文字
        "link": b["600"],               # 正文链接（实测白底 6.08:1 / 页底约 5.6:1）
        "focus-ring": b["500"],         # 焦点环（实测 4.53:1，远超 3:1 要求）
        # 状态（文字档 = 最深档；-mark = 中间档；-soft = 浅底）
        "success": s["700"], "success-mark": s["600"], "success-soft": s["50"],
        "warning": w["700"], "warning-mark": w["600"], "warning-soft": w["50"],
        "danger": d["700"], "danger-mark": d["600"], "danger-soft": d["50"],
        "info": b["700"], "info-mark": b["600"], "info-soft": b["50"],
    }


# ==========================================================================
# 四、对比度体检：把"文字色 × 底色"实际会用到的组合逐条判定 AA
# ==========================================================================
# 检查范围刻意覆盖三类（这三类最容易漏）：
#   ① 正文级别 4.5:1；② 大字/图标级别 3:1；③ **占位符与弱化文字**。
# 第 ③ 类是被遗漏最多的一类：几乎所有设计稿的 placeholder 都是浅灰，
# 而浅灰在浅底上普遍只有 2:1 左右，属于必不达标的取值。
CHECKS = [
    # (说明, 前景令牌, 背景令牌, 要求达标的比值)
    ("正文 / 页面底", "text-primary", "surface-base", 4.5),
    ("正文 / 卡片", "text-primary", "surface-card", 4.5),
    ("正文 / 凹陷区", "text-primary", "surface-sunken", 4.5),
    ("次要文字 / 卡片", "text-secondary", "surface-card", 4.5),
    ("弱化文字 / 卡片", "text-muted", "surface-card", 4.5),
    ("弱化文字 / 页面底", "text-muted", "surface-base", 4.5),
    ("弱化文字 / 凹陷区（表头）", "text-muted", "surface-sunken", 4.5),
    # 主色与交互
    ("主按钮文字 / 主色", "on-primary", "primary", 4.5),
    ("主按钮悬停", "on-primary", "primary-hover", 4.5),
    ("主按钮按下", "on-primary", "primary-active", 4.5),
    ("选中项文字 / 主色浅底", "text-primary", "primary-soft", 4.5),
    ("正文链接 / 卡片", "link", "surface-card", 4.5),
    ("正文链接 / 页面底", "link", "surface-base", 4.5),
    ("大号品牌数字 / 页面底（大字级）", "primary", "surface-base", 3.0),
    # 语义文字 × 自身浅底（最容易翻车的一组：同色相浅底会压低对比度）
    ("成功文字 / 成功浅底", "success", "success-soft", 4.5),
    ("告警文字 / 告警浅底", "warning", "warning-soft", 4.5),
    ("危险文字 / 危险浅底", "danger", "danger-soft", 4.5),
    ("信息文字 / 信息浅底", "info", "info-soft", 4.5),
    # 语义文字 × 白底（同一令牌还要在白底卡片上可用）
    ("成功文字 / 卡片", "success", "surface-card", 4.5),
    ("告警文字 / 卡片", "warning", "surface-card", 4.5),
    ("危险文字 / 卡片", "danger", "surface-card", 4.5),
    # 标记点/图标（非文字，控件级 3:1）
    ("成功标记 / 卡片（图标级）", "success-mark", "surface-card", 3.0),
    ("告警标记 / 卡片（图标级）", "warning-mark", "surface-card", 3.0),
    ("危险标记 / 卡片（图标级）", "danger-mark", "surface-card", 3.0),
    ("信息标记 / 卡片（图标级）", "info-mark", "surface-card", 3.0),
    ("各标记 / 自身浅底（图标级）", "danger-mark", "danger-soft", 3.0),
    # 下面这条是 v1.5.0 补的：告警条（试用期提示）实测是 mark 描边 + soft 底，
    # 原 #c08715 在此组合上只有 2.96:1，不达标 —— 说明"只测危险标记"会漏掉告警条这一类。
    ("告警标记 / 告警浅底（图标级）", "warning-mark", "warning-soft", 3.0),
    # 控件与焦点（功能性轮廓必须 3:1；分隔线是装饰性的，故不列入）
    ("控件描边 / 卡片（控件级）", "border-control", "surface-card", 3.0),
    ("控件描边 / 页面底（控件级）", "border-control", "surface-base", 3.0),
    ("焦点环 / 卡片（控件级）", "focus-ring", "surface-card", 3.0),
]


def run_checks(sem):
    """逐条计算对比度并判定，返回 (结果列表, 失败数)。"""
    rows, failed = [], 0
    for label, fg, bg, need in CHECKS:
        ratio = contrast(sem[fg], sem[bg])
        ok = ratio >= need
        if not ok:
            failed += 1
        rows.append((label, sem[fg], sem[bg], ratio, need, ok))
    return rows, failed


def check_grayscale_separation(sem, min_gap=12.0):
    """§6.2 强制条款的机器化版本：三态在灰度下必须可区分。

    为什么单独立一条门禁而不是并进 CHECKS：
      CHECKS 检查的是"前景 vs 背景"的对比度，是**成对**的；
      而"正常/告警/失败三者能否区分"是**三值之间的两两间距**，是对集合的约束。
      两者是不同的数学形式，混在一起会漏掉本类缺陷（v1.5.0 就是这样漏的：
      29 项对比度全绿，但成功与告警的灰度只差 5）。

    阈值 12/255 的来历：8px 实心圆点在白底上，亮度差小于约 4% 时人眼基本读不出差异；
      取 12（≈4.7%）留一点余量。标记档是状态点唯一纯色承载，故强制（阈值 12）；
      文字档只是冗余强化（状态由文字内容本身表达），阈值放到 10 ——
      因为它被"文字必须过 4.5:1"压住，可行灰度域只有 [0, 42]，
      硬按 12 去压只能牺牲"红=危险"的色相识别度，性价比不划算。
    """
    rows, failed = [], 0
    for tier, suffix, need in (("标记档（状态点/图标，唯一纯色承载）", "-mark", 12.0),
                               ("文字档（冗余强化，非唯一承载）", "", 10.0)):
        vals = {}
        for fam in ("success", "warning", "danger"):
            vals[fam] = rel_luminance(sem[fam + suffix]) * 255.0
        order = sorted(vals.items(), key=lambda kv: kv[1])
        gaps = [(order[i][0], order[i + 1][0], order[i + 1][1] - order[i][1])
                for i in range(len(order) - 1)]
        gap_min = min(g[2] for g in gaps)
        ok = gap_min >= need
        if suffix == "-mark" and not ok:
            failed += 1
        rows.append((tier, vals, gaps, gap_min, ok, need))
    return rows, failed


def print_report(pal, sem):
    """打印人类可读的体检报告（供人工确认，也是文档里那些数字的来源）。"""
    print("=" * 86)
    print("一、主色阶（品牌锚点 %s，色相 %.1f°）" % (BRAND_BLUE, BRAND_HUE))
    print("=" * 86)
    for k, v in pal["primitive"]["blue"].items():
        print("  blue-%-4s %s" % (k, v))

    print("\n" + "=" * 86)
    print("二、中性阶（掺入 %.3f 品牌蓝彩度，**非纯灰**）" % 0.008)
    print("=" * 86)
    for k, v in pal["primitive"]["neutral"].items():
        print("  neutral-%-4s %s" % (k, v))

    print("\n" + "=" * 86)
    print("三、语义色阶")
    print("=" * 86)
    for fam in ("success", "warning", "danger"):
        print("  %-8s %s" % (fam, "  ".join("%s=%s" % (k, v) for k, v in pal["primitive"][fam].items())))

    print("\n" + "=" * 86)
    print("四、语义令牌映射（业务样式只引用这一层）")
    print("=" * 86)
    for k, v in sem.items():
        print("  --color-%-16s %s" % (k, v))

    rows, failed = run_checks(sem)
    print("\n" + "=" * 86)
    print("五、WCAG 对比度体检（不达标会标 FAIL，必须修掉再交付）")
    print("=" * 86)
    print("  %-30s %-9s %-9s %8s %6s  %s" % ("组合", "前景", "背景", "实测", "要求", "结论"))
    print("  " + "-" * 80)
    for label, fg, bg, ratio, need, ok in rows:
        print("  %-30s %-9s %-9s %7.2f %6.1f  %s"
              % (label, fg, bg, ratio, need, "OK" if ok else "FAIL"))
    print("  " + "-" * 80)
    print("  合计 %d 项，失败 %d 项" % (len(rows), failed))

    grows, gfailed = check_grayscale_separation(sem)
    print("\n" + "=" * 86)
    print("六、灰度可辨性体检（规范 §6.2 强制条款：三态在灰度下必须可区分）")
    print("=" * 86)
    for tier, vals, gaps, gap_min, ok, need in grows:
        print("  %s" % tier)
        print("     灰度值 %s" % "  ".join("%s=%.1f" % (k, v) for k, v in vals.items()))
        print("     相邻间距 %s  最小 %.1f（要求 >= %.1f）  %s"
              % ("  ".join("%s↔%s=%.1f" % g for g in gaps), gap_min, need, "OK" if ok else "FAIL"))
    failed += gfailed
    return failed


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="生成并体检设计令牌")
    ap.add_argument("--css", action="store_true", help="额外打印可直接粘贴的 CSS 变量块")
    args = ap.parse_args()

    palette = build_palette()
    semantic = build_semantic(palette)
    fails = print_report(palette, semantic)

    if args.css:
        print("\n" + "=" * 86)
        print("六、CSS 令牌块（可直接粘贴）")
        print("=" * 86)
        print(":root{")
        for k, v in semantic.items():
            print("  --color-%s: %s;" % (k, v))
        print("}")

    # 有 FAIL 就以非零码退出：便于将来接入 CI，把"配色不达标"挡在提交之前
    raise SystemExit(1 if fails else 0)
