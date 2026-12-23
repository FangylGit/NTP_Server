# -*- coding: utf-8 -*-
"""构建 NTP_Server Linux 源码运行包（通用 systemd x86_64）。

用法（Windows 开发机或 Linux 均可，仅用标准库）：
    python 03_linux系统程序/_pkg_src/build_linux.py

产物：
    03_linux系统程序/NTP_Server_<版本>_linux/         解压后的完整部署目录
    03_linux系统程序/NTP_Server_<版本>_linux.tar.gz   交付压缩包（保留可执行位）

说明：
    · app/    服务端源码运行文件 + frontend/ + 出厂 config.ini
    · vendor/ 从 _pkg_src/wheels/*.whl 解压出的离线依赖（cryptography，manylinux_2_28 x86_64）
    · 其余为 install.sh / uninstall.sh / start.sh / stop.sh / status.sh / 使用手册_Linux.md
"""
import os
import shutil
import stat
import sys
import tarfile
import time
import zipfile
from pathlib import Path

PKG_SRC = Path(__file__).resolve().parent                    # 03_linux系统程序/_pkg_src
OUT_ROOT = PKG_SRC.parent                                    # 03_linux系统程序
ROOT = OUT_ROOT.parent                                       # 项目根
CODE_DIR = ROOT / "01_系统源码"
DEPLOY_DIR = ROOT / "02_win系统程序" / "服务端"
TEMPLATE_DIR = PKG_SRC / "templates"
WHEEL_DIR = PKG_SRC / "wheels"

# 仅 Windows 构建/服务工具，Linux 不需要也不应带进运行包
EXCLUDE_PY = {"build_release.py", "ntp_service.py", "install_service.py"}
SCRIPTS = ["install.sh", "uninstall.sh", "start.sh", "stop.sh", "status.sh"]
EXEC_FILES = set(SCRIPTS)


def read_version() -> str:
    return (ROOT / "version.txt").read_text(encoding="utf-8").strip()


def ignore_cache(_dir, names):
    return [n for n in names if n in ("__pycache__", ".pytest_cache") or n.endswith((".pyc", ".pyo"))]


def copy_app(stage: Path):
    app = stage / "app"
    app.mkdir(parents=True, exist_ok=True)
    count = 0
    for p in sorted(CODE_DIR.glob("*.py")):
        if p.name in EXCLUDE_PY:
            continue
        shutil.copy2(p, app / p.name)
        count += 1
    # 前端源与内嵌生成物
    shutil.copytree(CODE_DIR / "frontend", app / "frontend", ignore=ignore_cache)
    # 出厂配置模板（与 Windows 交付包同源）
    shutil.copy2(DEPLOY_DIR / "config.ini", app / "config.ini")
    os.chmod(app / "config.ini", 0o600)
    # 面板「客户端下载」与「OTA 升级」所需的 Windows 客户端文件（与 Windows 交付包同源）
    client_zip = ROOT / "02_win系统程序" / "客户端" / "NTPClient.zip"
    upgrade_exe = DEPLOY_DIR / "升级包" / "NTPClient.exe"
    missing = [str(p) for p in (client_zip, upgrade_exe) if not p.is_file()]
    if missing:
        print("[build] 错误：缺少客户端交付文件（请先运行 01_系统源码/客户端/build_client.py）：", file=sys.stderr)
        for p in missing:
            print("  - " + p, file=sys.stderr)
        sys.exit(1)
    (app / "客户端工具").mkdir(parents=True, exist_ok=True)
    (app / "升级包").mkdir(parents=True, exist_ok=True)
    shutil.copy2(client_zip, app / "客户端工具" / "NTPClient.zip")
    shutil.copy2(upgrade_exe, app / "升级包" / "NTPClient.exe")
    print(f"[build] app: {count} 个 .py + frontend/ + config.ini + 客户端工具/NTPClient.zip + 升级包/NTPClient.exe")
    return count


def extract_wheels(stage: Path) -> int:
    vendor = stage / "vendor"
    vendor.mkdir(parents=True, exist_ok=True)
    wheels = sorted(WHEEL_DIR.glob("*.whl"))
    if not wheels:
        print("[build] 错误：_pkg_src/wheels 下没有 wheel 文件", file=sys.stderr)
        sys.exit(1)
    for whl in wheels:
        with zipfile.ZipFile(whl) as zf:
            for info in zf.infolist():
                target = (vendor / info.filename).resolve()
                if not str(target).startswith(str(vendor.resolve())):
                    raise RuntimeError(f"非法压缩路径: {info.filename}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        print(f"[build] vendor <- {whl.name}")
    return len(wheels)


def copy_templates(stage: Path, version: str):
    for name in SCRIPTS:
        src = TEMPLATE_DIR / name
        dst = stage / name
        dst.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
        os.chmod(dst, 0o755)
    for name in ("README.md", "使用手册_Linux.md"):
        text = (TEMPLATE_DIR / name).read_text(encoding="utf-8")
        text = text.replace("2.0.1", version)  # 文档示例中的版本号随当前版本替换
        (stage / name).write_text(text, encoding="utf-8")
    shutil.copy2(ROOT / "LICENSE", stage / "LICENSE")
    (stage / "version.txt").write_text(version + "\n", encoding="utf-8")
    (stage / "release_notes.txt").write_text(
        f"NTP_Server {version} Linux 版（源码运行包，通用 systemd x86_64）\n"
        f"构建时间：{time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"适配内容：Linux 机器码（/etc/machine-id+MAC+主机名）、clock_settime 步进校时、"
        f"adjtime 平滑微调、systemd 服务安装脚本、离线 cryptography 依赖、文件权限 600 加固。\n",
        encoding="utf-8",
    )


def make_tar(stage: Path, tar_path: Path, arc_root: str):
    if tar_path.exists():
        tar_path.unlink()
    with tarfile.open(tar_path, "w:gz") as tf:
        for path in sorted([stage] + list(stage.rglob("*"))):
            rel = path.relative_to(stage).as_posix()
            arcname = arc_root if rel == "." else f"{arc_root}/{rel}"
            ti = tf.gettarinfo(str(path), arcname=arcname)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            ti.mtime = int(path.stat().st_mtime)
            if path.is_dir():
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                ti.mode = 0o755 if path.name in EXEC_FILES else 0o644
                with open(path, "rb") as f:
                    tf.addfile(ti, f)


def main():
    version = read_version()
    pkg_name = f"NTP_Server_{version}_linux"
    stage = OUT_ROOT / pkg_name
    tar_path = OUT_ROOT / f"{pkg_name}.tar.gz"
    print(f"[build] 版本 {version} -> {stage}")
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    copy_app(stage)
    extract_wheels(stage)
    copy_templates(stage, version)
    make_tar(stage, tar_path, pkg_name)
    files = sum(1 for p in stage.rglob("*") if p.is_file())
    print(f"[build] 完成：{stage}（{files} 个文件）")
    print(f"[build] 压缩包：{tar_path}（{tar_path.stat().st_size / 1024 / 1024:.2f} MB）")


if __name__ == "__main__":
    main()
