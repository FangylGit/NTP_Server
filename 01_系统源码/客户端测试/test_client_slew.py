# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】平滑微调（slew）功能的自动检查脚本
# ======================================================================
# 这个脚本专门验证“时间校准不跳变”的那套逻辑有没有写对。它只做数学计算和
# 决策判断的检查，绝不修改本机时间、不碰任何真实配置文件。
#
# 怎么运行（用带界面库的 32 位 Python，因为客户端源码顶部 import tkinter）：
#     "C:\Program Files (x86)\Python314-32\python.exe" 01_系统源码\客户端测试\test_client_slew.py
# ======================================================================
"""客户端平滑微调（slew）单元测试：纯函数 + 决策逻辑，零系统副作用。"""
import importlib.util  # 按路径加载客户端源码
import os  # 路径处理
import sys  # 解释器信息

HERE = os.path.dirname(os.path.abspath(__file__))  # 本脚本目录
SRC = os.path.join(os.path.dirname(HERE), "客户端")  # 客户端源码目录

PASSED = []  # 通过的用例名
FAILED = []  # 失败的用例（名称, 说明）


def check(name, cond, detail=""):
    """记录一条断言结果（不抛异常，跑完全部用例再统一汇总）。"""
    if cond:
        PASSED.append(name)
        print("  [OK]   %s" % name)
    else:
        FAILED.append((name, detail))
        print("  [FAIL] %s  %s" % (name, detail))


# ---- 加载客户端源码为模块 ----
spec = importlib.util.spec_from_file_location("ntp_client_slew_ut", os.path.join(SRC, "ntp_client.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


# ============ 1. 微调量计算（纯函数）============
def test_compute_adjustment():
    """微调量：偏慢要调快、偏快要调慢、幅度要被 max_ppm 夹住。"""
    print("\n[1] 微调量计算 compute_slew_adjustment()")
    base = 156250  # 系统典型每滴答单位
    # 偏差为 0 → 调整量等于基准（不改速率）
    check("零偏差保持基准速率",
          mod.compute_slew_adjustment(0.0, base, 200) == base, "")
    # 本机偏慢（offset>0）→ 调整量变大（时钟走快）
    fast = mod.compute_slew_adjustment(0.5, base, 200)
    check("本机偏慢→调快（调整量>基准）", fast > base, "fast=%d base=%d" % (fast, base))
    # 本机偏快（offset<0）→ 调整量变小（时钟走慢）
    slow = mod.compute_slew_adjustment(-0.5, base, 200)
    check("本机偏快→调慢（调整量<基准）", slow < base, "slow=%d base=%d" % (slow, base))
    # 巨大偏差也不能超过 max_ppm 对应的调整量
    huge = mod.compute_slew_adjustment(1000.0, base, 200)
    cap = base + int(round(200 / 1_000_000.0 * base))
    check("超大偏差被 max_ppm 夹住（不会把时钟拨飞）", huge == cap,
          "huge=%d cap=%d" % (huge, cap))
    # 单调性：偏差越大，调得越快
    check("偏差越大调得越快（单调）",
          mod.compute_slew_adjustment(0.8, base, 200) > mod.compute_slew_adjustment(0.2, base, 200), "")


# ============ 2. 校时决策（纯函数，核心）============
class _Cfg:
    """假配置对象：只需实现 get() 即可（choose_clock_action 只读这一个方法）。"""

    def __init__(self, **kw):
        self.d = kw

    def get(self, key, default=""):
        return self.d.get(key, default)


def test_choose_action():
    """决策：荒谬值拒绝、大偏差步进、中偏差微调、小偏差停止。"""
    print("\n[2] 校时决策 choose_clock_action()")
    cfg = _Cfg(slewEnabled="1")
    # 荒谬偏差 → 拒绝（护栏仍是最优先）
    act, _ = mod.choose_clock_action(200000000.0, cfg, step_threshold=0.5)
    check("+6.3 年荒谬偏差被拒绝", act == "reject", act)
    act, _ = mod.choose_clock_action(-90000.0, cfg, step_threshold=0.5)
    check("负向超 24 小时被拒绝", act == "reject", act)
    act, _ = mod.choose_clock_action(None, cfg, step_threshold=0.5)
    check("非法偏差(None)被拒绝", act == "reject", act)
    # 大偏差 → 步进
    act, _ = mod.choose_clock_action(2.0, cfg, step_threshold=0.5)
    check("偏差 2 秒 > 0.5 阈值 → 步进", act == "step", act)
    act, _ = mod.choose_clock_action(-1.0, cfg, step_threshold=0.5)
    check("负向偏差 1 秒 → 步进", act == "step", act)
    # 中偏差 → 微调（不跳变，这是本次新增的核心路径）
    act, _ = mod.choose_clock_action(0.3, cfg, step_threshold=0.5)
    check("偏差 0.3 秒 → 平滑微调（不跳变）", act == "slew", act)
    act, _ = mod.choose_clock_action(-0.1, cfg, step_threshold=0.5)
    check("负向偏差 0.1 秒 → 平滑微调", act == "slew", act)
    # 极小偏差 → 停止微调
    act, _ = mod.choose_clock_action(0.002, cfg, step_threshold=0.5)
    check("偏差 2 毫秒 → 已对准，停止微调", act == "stop", act)
    # 等于阈值边界：0.5 不算超（>严格大于才步进），落在 slew 区间
    act, _ = mod.choose_clock_action(0.5, cfg, step_threshold=0.5)
    check("偏差恰好等于阈值 → 仍走微调（边界不跳）", act == "slew", act)

    # 关闭微调开关 → 中偏差也应退回步进
    cfg_off = _Cfg(slewEnabled="0")
    act, _ = mod.choose_clock_action(0.3, cfg_off, step_threshold=0.5)
    check("关闭微调开关 → 中偏差退化为步进", act == "step", act)
    for v in ("false", "no", "OFF", ""):
        act, _ = mod.choose_clock_action(0.3, _Cfg(slewEnabled=v), step_threshold=0.5)
        check("slewEnabled=%r 视为关闭→步进" % v, act == "step", act)


# ============ 3. 停止微调是幂等的（可反复调用）============
def test_slew_stop_idempotent():
    """slew_stop 在未微调时必须安全返回，可在退出路径反复调用。"""
    print("\n[3] 停止微调幂等性 slew_stop()")
    mod._slew_active = False
    mod.slew_stop()  # 不应抛异常
    mod.slew_stop()
    check("未微调时重复调用不报错", mod._slew_active is False, "")


# ============ 4. 配置项与版本号 ============
def test_config_and_version():
    """新增的三个配置项要在默认值里，版本号要升级（否则 OTA 到不了现场）。"""
    print("\n[4] 配置项与版本号")
    for key in ("slewEnabled", "slewStepThreshold", "slewMaxPpm"):
        check("默认配置含 %s" % key, key in mod.Config.DEFAULTS, "")
    check("默认启用微调", mod.Config.DEFAULTS["slewEnabled"] == "1", "")
    check("默认步进阈值 0.5 秒", abs(float(mod.Config.DEFAULTS["slewStepThreshold"]) - 0.5) < 1e-9, "")
    check("默认微调速度 200ppm", abs(float(mod.Config.DEFAULTS["slewMaxPpm"]) - 200) < 1e-9, "")
    check("版本号已升到 2.0.1（OTA 才能下发）", mod.CLIENT_VERSION == "2.0.1", mod.CLIENT_VERSION)


# ============ 5. 退出恢复已接线 ============
def test_exit_hook_source():
    """源码层面确认：atexit 已注册、quit_app 里调用了 slew_stop。"""
    print("\n[5] 退出恢复接线（源码检查）")
    src_path = os.path.join(SRC, "ntp_client.py")
    with open(src_path, "r", encoding="utf-8") as f:
        src = f.read()
    check("main() 中注册了 atexit 恢复钩子", "atexit.register(slew_stop)" in src, "")
    check("quit_app() 中调用了 slew_stop", "slew_stop()" in src, "")


# ============ 汇总 ============
def main():
    print("=" * 60)
    print("客户端平滑微调（slew）单元测试  ·  %s" % sys.version.split()[0])
    print("=" * 60)
    test_compute_adjustment()
    test_choose_action()
    test_slew_stop_idempotent()
    test_config_and_version()
    test_exit_hook_source()
    print("\n" + "=" * 60)
    print("结果：通过 %d 项，失败 %d 项" % (len(PASSED), len(FAILED)))
    if FAILED:
        for name, detail in FAILED:
            print("  [失败] %s  %s" % (name, detail))
        sys.exit(1)
    print("全部通过。")


if __name__ == "__main__":
    main()
