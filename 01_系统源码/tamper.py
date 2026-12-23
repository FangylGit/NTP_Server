# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】发现"有人偷偷改了系统时间"
# ======================================================================
# 如果本程序正在校准时钟，突然被别人（手工改时间、别的校时软件、
# 虚拟机快照恢复）拨了一下，报时就会出错，必须能发现。
# 做法很朴素：同时记下两个"起点"—— 一个是电脑显示的当前时间，另一个是
# 只会一直往前走、不受改时间影响的计时器读数。过一会儿再比一比：
# 两个读数走过的长度对不上，就说明中间有人动过系统时间。
# 大致流程：启动时 reset_tamper_anchor 记起点 → 后台定时调
# check_clock_tamper 比对 → 差值超过设定秒数就发告警、并重新记起点。
# 关键判断：本程序自己合法校时之后会重新记起点，避免把自己的校准误报成
# "被篡改"。
# ======================================================================
# 时钟防篡改监控域（P3 单体拆域：从 ntp_server.py 抽出）
# ---------------------------------------------------------------------------
# 职责：用「墙上时钟 + 单调时钟」双锚点，检测系统时钟是否被本程序之外的力量
# 改动（人工 date 命令、其它校时软件、虚拟机快照恢复等），并上报告警。
#
# 为什么独立成域（归属判据：看知识归属与唯一使用方）：
#   本域持有自己的状态（_tamper_anchor_wall / _tamper_anchor_mono）、自己的
#   配置项（tamper_check_enabled / tamper_threshold_s），且是一个「叶子特性」
#   —— 只调用告警域，不编排任何其它域。域外只有三处调用它：main 启动建锚、
#   sync_loop 合法校时后重锚、report 手动校时后重锚、licensing 每分钟巡检。
#   这类「自带状态 + 自带配置 + 被多方调用的叶子特性」与 winlog 同类，不属于
#   组合根（main 只应留装配逻辑），故抽出。
#
# 依赖方向：import alarm（上游告警域）+ ns.cfg（主模块运行态配置）。
#   注意 ns.cfg 必须在**调用期**读取、不得在导入期访问（见下）。
# 本域状态在本文件内是普通模块级全局（含 global 声明）；**域外一律以
#   tamper.xxx 访问**，不要再在主模块留第二份同名状态 —— 否则主模块里那份
#   永远是 0，防篡改会变成「永不触发」且零报错。
import time  # 双锚点基础：time.time（墙上时钟）/ time.monotonic（单调时钟）

import alarm  # 告警域：检测到外部改钟时上报
import ntp_server as ns  # 反向引用主模块：只为了读 ns.cfg（守卫保证拿到同一实例）


# ---- 时钟防篡改锚点（wall/mono 双锚点）----
_tamper_anchor_wall = 0.0   # 锚点墙上时钟（time.time 基准）
_tamper_anchor_mono = 0.0   # 锚点单调时钟（time.monotonic 基准，不受校时影响）


def reset_tamper_anchor():
    """重置防篡改锚点到当前时刻。

    调用时机：服务启动时、每次合法校时（步进）成功后。
    锚点语义：mono 不受系统校时影响，wall 随系统时钟变化；
    若 wall 偏离"锚点 wall + mono 增量"超过阈值，说明系统时钟被外部修改。
    """
    global _tamper_anchor_wall, _tamper_anchor_mono  # 声明操作本模块全局变量
    _tamper_anchor_wall = time.time()  # 记录当前墙上时钟
    _tamper_anchor_mono = time.monotonic()  # 记录当前单调时钟


# ----------------------------------------------------------------------
# 给新手：后台定时调用，检查系统时间有没有被别人动过。
# 算法一句话：用那个不受改时间影响的计时器算出"现在本该是几点"，
# 再和电脑实际显示的钟比一比，差太多就是被改过。
# 三个判断：功能没开就直接返回；第一次调用先记起点；差值超过设定秒数
# 才发告警并重新记起点（小误差属正常，不报警）。
# ----------------------------------------------------------------------
def check_clock_tamper():
    """检测系统时钟是否被外部手动修改（防篡改监控）。

    原理：单调时钟 mono 恒定前进且不受校时影响，因此"wall 应等于
    锚点 wall + (mono - 锚点 mono)"；实际 wall 偏离超过阈值即判定为
    外部修改（人工 date 命令、其他校时软件、VM 快照恢复等）。

    检测到篡改：告警一次（去抖由告警通道负责）并重置锚点，
    后续由上游同步把时钟校正回来。返回是否检测到篡改。
    """
    # ns.cfg 只在调用期读取：本模块可能在主模块完成 cfg 赋值前就被 import，
    # 导入期取属性会拿到 None / AttributeError（report.py 文件头同款纪律）。
    if not ns.cfg.get("tamper_check_enabled", True):
        return False  # 未启用
    if _tamper_anchor_mono <= 0:
        reset_tamper_anchor()  # 首次调用先建锚
        return False
    expected_wall = _tamper_anchor_wall + (time.monotonic() - _tamper_anchor_mono)  # 期望墙上时钟
    actual_wall = time.time()  # 实际墙上时钟
    drift = actual_wall - expected_wall  # 外部修改导致的偏移
    if abs(drift) > float(ns.cfg.get("tamper_threshold_s", 2.0)):
        alarm.trigger_alarm("WARNING", "系统时钟被外部修改",
                      f"检测到系统时钟被外部改变 {drift:+.1f} 秒（非本程序校时行为），"
                      f"可能是人工修改、其他校时软件或虚拟机快照恢复；将等待下次上游同步校正")
        reset_tamper_anchor()  # 重锚（以修改后的时钟为新基准，等待上游校正）
        return True
    return False
