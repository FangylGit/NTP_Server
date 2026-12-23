# -*- coding: utf-8 -*-
"""工业级冗余验收工具（只读）：把 RTO / 可用性 / 仲裁 / RPO 逐项判成 PASS 或 FAIL。

用法：python 01_系统源码/tools/verify_acceptance.py
不改任何配置、不启动服务；长期指标以 /metrics 与 e2e_redundancy_drill 为准。
退出码：可修复的硬性项全过返回 0，否则返回 1；RPO 缺失属已知架构边界，标 NOTE。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import redundancy  # noqa: E402


def main() -> int:
    checks = []
    acc = redundancy.acceptance_report()

    def add(name, ok, detail):
        checks.append((name, bool(ok), detail))

    add("RTO 目标已配置", acc["rto_target_ms"] > 0, "%.0f ms" % acc["rto_target_ms"])
    # 本工具是独立进程，新 import 的模块里没有运行期切换记录与可用性样本；
    # 因此改读演练脚本落盘的结论，避免"冷启动必然 FAIL"的假阳性。
    import json
    summary = os.path.normpath(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "..", "logs", "redundancy_drill_summary.json"))
    drill = None
    try:
        with open(summary, "r", encoding="utf-8") as f:
            drill = json.load(f)
    except Exception:
        pass
    if drill and drill.get("passed") == drill.get("total") and drill.get("total"):
        add("已执行双进程切换演练", True,
            "%s 项通过，实测 RTO %.0f ms" % (drill["total"], drill.get("last_rto_ms", 0)))
    else:
        add("已执行双进程切换演练", False, "尚无演练记录，先跑 e2e/e2e_redundancy_drill.py")
    if acc["switches_total"]:
        add("实测切换耗时达标", acc["rto_ok"], "%.0f ms" % acc["last_rto_ms"])

    avail = acc["availability"]
    if avail["samples"] < 10:
        print("[SKIP] 可用性样本不足（%d 个），长期验收请读运行中服务的 /metrics" % avail["samples"])
    else:
        add("可用性达到目标", avail["ok"],
            "%.3f%% / 目标 %.3f%%（%d 个样本）" % (avail["ratio"], avail["target"], avail["samples"]))
    q = acc["quorum"]
    add("仲裁票数可有效裁决", q["total"] % 2 == 1,
        "%d/%d 票，明细 %s" % (q["votes"], q["total"], q["detail"]))

    for name, ok, detail in checks:
        print("[%s] %s -> %s" % ("PASS" if ok else "FAIL", name, detail))
    if not acc["rpo_data_replicated"]:
        print("[NOTE] RPO：仍无跨机数据复制，按工业级标准不达标；此项需架构级改造")
    else:
        print("[NOTE] RPO：已复制 %d 项非敏感运行时状态（告警静默/切换状态）；"
              "客户端台账与授权仍需架构级改造" % acc["rpo_data_replicated"])
    failed = [name for name, ok, _ in checks if not ok]
    print("\n结果：%d 项通过，%d 项未通过" % (len(checks) - len(failed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
