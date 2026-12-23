# -*- coding: utf-8 -*-
"""M15 真双进程故障注入演练：两个独立 Python 进程各跑一份完整冗余状态机。

与 tests/test_redundancy_drill.py（单进程函数级）的区别：这里用 subprocess
起两个**独立进程**，各自 import redundancy、各维护自己的 _STATE 与状态文件，
模拟「主机连上游也断了 / 备机上游正常并确认主机失联」的现场场景。
校验备机提升、主机不提升、NTP 质量标记、RTO 达标与逐次切换留痕。

运行：cd 代码 && python e2e/e2e_redundancy_drill.py
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CHILD = r'''
import json, os, sys, time
sys.path.insert(0, r"__ROOT__")
import ntp_server as ns
import redundancy
role = os.environ["DRILL_ROLE"]
witness = os.environ["DRILL_WITNESS"] == "1"
ns.cfg = dict(ns.DEFAULTS)
ns.cfg.update({"redundancy_mode": "hot_standby", "redundancy_role": role,
               "log_dir": os.environ["DRILL_DIR"], "redundancy_vip_enabled": False})
ns._synced = witness
ns._upstream = "127.0.0.1" if witness else ""
ns._last_sync = time.time() if witness else 0.0
redundancy._STATE.update({
    "enabled": True, "running": False, "mode": "hot_standby", "role": role,
    "peers": ["127.0.0.1"], "active": False, "switch_count": 0,
    "switch_history": [], "last_switch_duration_ms": 0.0,
    "last_switch_reason": "", "first_failure_ts": time.time() - 2.0,
    "takeover": (role == "secondary"), "config_drift": False,
})
redundancy._apply_activation()
st = redundancy.redundancy_status()
print(json.dumps({
    "role": role,
    "active": bool(st["active"]),
    "switch_count": int(st["switch_count"]),
    "last_rto_ms": float(st["acceptance"]["last_rto_ms"]),
    "rto_ok": bool(st["acceptance"]["rto_ok"]),
    "history": len(st["switch_history"]),
    "quality": redundancy.time_quality(),
}, ensure_ascii=False, default=str))
'''


def _run(role, witness, workdir):
    env = dict(os.environ)
    env.update({"DRILL_ROLE": role, "DRILL_WITNESS": "1" if witness else "0",
                "DRILL_DIR": workdir, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
    code = CHILD.replace("__ROOT__", ROOT.replace("\\", "\\\\"))
    r = subprocess.run([sys.executable, "-c", code], env=env,
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError("%s 进程失败：%s" % (role, r.stderr[-800:]))
    return json.loads(r.stdout.strip().splitlines()[-1])


def main():
    passed, failed = 0, []

    def check(name, ok, detail=""):
        nonlocal passed
        if ok:
            passed += 1
            print("[OK]   %s %s" % (name, detail))
        else:
            failed.append(name)
            print("[FAIL] %s %s" % (name, detail))

    with tempfile.TemporaryDirectory(prefix="ntp_drill_") as d:
        primary = _run("primary", False, os.path.join(d, "a"))
        standby = _run("secondary", True, os.path.join(d, "b"))

    check("主机上游也断时不提升为优选源", primary["active"] is False,
          "active=%s" % primary["active"])
    check("主机时间标记不可同步", primary["quality"]["level"] == "unsynchronized",
          "level=%s" % primary["quality"]["level"])
    check("备机确认失联后提升", standby["active"] is True,
          "active=%s" % standby["active"])
    check("备机对外宣称正常质量", standby["quality"]["level"] == "normal",
          "stratum=%s" % standby["quality"]["stratum"])
    check("备机记录了一次切换", standby["switch_count"] == 1,
          "count=%s" % standby["switch_count"])
    check("切换留痕逐次可查", standby["history"] == 1,
          "history=%s" % standby["history"])
    check("实测 RTO 达标", standby["rto_ok"] is True,
          "%.0f ms" % standby["last_rto_ms"])

    # 把演练结论落盘：验收工具是另一个进程，读不到本进程内存里的结果
    try:
        import time
        log_dir = os.path.join(os.path.dirname(ROOT), "logs")
        os.makedirs(log_dir, exist_ok=True)
        with open(os.path.join(log_dir, "redundancy_drill_summary.json"),
                  "w", encoding="utf-8") as f:
            json.dump({"ts": time.time(), "passed": passed,
                       "total": passed + len(failed),
                       "last_rto_ms": standby["last_rto_ms"]}, f, ensure_ascii=False)
    except Exception:
        pass
    print("\n===== 双进程故障注入演练：%d 通过，%d 失败 =====" % (passed, len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
