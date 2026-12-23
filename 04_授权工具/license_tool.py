#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】给客户"发授权码"的小工具
# ======================================================================
# 这是给厂商/管理员用的独立程序，不参与服务器运行。打开后直接是一个窗口：
# 输入客户提供的机器码和到期日，就能生成授权码或 .lic 授权文件，
# 客户拿去在服务器面板上激活。
# 两种用法：双击直接开窗口填写；或在命令行带参数生成 / 校验。
# 每签一次会自动把客户、机器码、到期日记到 exe 同目录的 license_data.db，
# 方便以后查"谁到期了、该续费了"。
# 大致流程：收集机器码、有效期等信息 → 调用 license_crypto.py 里的算法
# 算出授权码或生成加密文件 → 输出给使用者并记一笔账。
# 关键判断：授权码和机器码绑定，换台机器就失效；算法必须和服务器用的是
# 同一份，否则生成的码在服务器上验不过。
# ======================================================================
"""NTP 授权码 / License 文件生成工具。

使用方式：
  1. 无参数双击运行：直接打开窗口（不再启动浏览器）。
     签发结果自动记入 exe 同目录的 license_data.db，可查客户与到期记录。
  2. 命令行模式（保留）：
     license_tool.exe --machine-code
     license_tool.exe --gen-auth-code "A1B2-C3D4-E5F6-7890" --expire 2027-12-31
     license_tool.exe --gen-auth-code "A1B2-C3D4-E5F6-7890" --permanent
     license_tool.exe --gen-license-file "A1B2-C3D4-E5F6-7890" --expire 2027-12-31 --output xxx.lic
     license_tool.exe --verify
"""

import os
import sys
import json
import sqlite3
import argparse
import subprocess
from datetime import datetime, timedelta

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# 获取程序真实所在目录（兼容 PyInstaller 单文件模式）
if getattr(sys, "frozen", False):
    _REAL_EXE = os.path.abspath(sys.argv[0])
else:
    _REAL_EXE = os.path.abspath(__file__)

# 把项目 01_系统源码/ 目录加入模块搜索路径，以便导入 license_crypto
_PROJECT_ROOT = os.path.dirname(os.path.dirname(_REAL_EXE))
_CODE_DIR = os.path.join(_PROJECT_ROOT, "01_系统源码")
if os.path.isdir(_CODE_DIR) and _CODE_DIR not in sys.path:
    sys.path.insert(0, _CODE_DIR)

# BASE_DIR 为 license_tool.exe 所在目录（客户运行授权工具的目录）
BASE_DIR = os.path.dirname(_REAL_EXE)

# 共享授权逻辑（授权码生成/校验、License 文件加解密）
from license_crypto import (
    generate_auth_code,
    verify_auth_code,
    clean_code,
    create_license_data,
    save_license_file,
    load_license_file,
    decrypt_license,
    encrypt_license,
    get_machine_code,
    set_signing_key,
)

# ======================================================================
# 【重要】授权签发私钥
# ======================================================================
# 为什么要有它：服务端只用公钥验签（`01_系统源码/license_crypto.py` 的
# `_LICENSE_PUBLIC_KEY_PEM`），签名的私钥必须由签发方持有。本工具就是
# 唯一的签发方。
#
# 【密钥保管规则】源码仓库里**不再保存私钥明文**，运行时按以下顺序加载：
#   1) 环境变量 WIN_NTP_SIGNING_KEY_PEM（PEM 文本）；
#   2) 环境变量 WIN_NTP_SIGNING_KEY_FILE 指向的文件；
#   3) 与本脚本/exe 同目录的 license_signing_key.pem（本机签发用，已被 .gitignore 排除）；
#   4) 打包时由 build_release.py 注入的内置模块 _license_key_embedded（仅发布用 exe 内置）。
# 全部找不到时签发函数会明确拒绝（失败关闭），不会使用任何弱密钥。
#
# 三条现场必须遵守的铁律：
#   1) 本工具**只给厂商/授权管理员**，不能交给客户，更不能放进客户交付包
#      （发版脚本已把「授权工具」目录从交付 zip 中剔除）。
#   2) 换了这把私钥，就必须同时更新服务端公钥并重发服务端安装包，
#      否则新签的授权码在所有已部署机器上都验不过。
#   3) 私钥一旦泄露（例如把本工具源码或 exe 给了外人），等于任何人都能
#      伪造授权；此时应重新生成密钥对并按第 2 条重发版。
# 没有它时的表现（历史上真实踩过）：点"生成授权码"后界面只显示"网络错误"，
# 试用期一到期系统就再也无法激活。
SIGNING_KEY_FILENAME = "license_signing_key.pem"


def _load_signing_private_key() -> str:
    """按约定优先级加载签发私钥；未找到时返回空串（失败关闭，不静默使用弱密钥）。"""
    pem = (os.environ.get("WIN_NTP_SIGNING_KEY_PEM", "") or "").strip()
    if pem:
        return pem
    candidates = []
    env_file = (os.environ.get("WIN_NTP_SIGNING_KEY_FILE", "") or "").strip()
    if env_file:
        candidates.append(env_file)
    candidates.append(os.path.join(BASE_DIR, SIGNING_KEY_FILENAME))
    for path in candidates:
        try:
            if path and os.path.isfile(path):
                with open(path, "r", encoding="utf-8") as f:
                    text = f.read().strip()
                if text:
                    return text
        except OSError:
            continue
    try:  # 发布用 exe 由 build_release.py 注入内置私钥模块；源码仓库不包含该模块
        from _license_key_embedded import PRIVATE_KEY_PEM as _embedded_pem
        if _embedded_pem and str(_embedded_pem).strip():
            return str(_embedded_pem).strip()
    except Exception:
        pass
    return ""


_SIGNING_PRIVATE_KEY_PEM = _load_signing_private_key()

if _SIGNING_PRIVATE_KEY_PEM:
    set_signing_key(_SIGNING_PRIVATE_KEY_PEM)


# ======================================================================
# 机器指纹与机器码
# ======================================================================
# 机器码算法与服务端共用 license_crypto.get_machine_code（单一真源）。
# 历史教训：本工具曾自己实现一份指纹算法，取 C 盘序列号的格式与服务端不同，
# 同一台机器算出两个码，导致"在服务器上读码去签授权"永远激活不了。
# 下面保留同名函数只是为了兼容既有调用点，实际计算全部委托给共用实现。


def get_fingerprint_details() -> list:
    """获取硬件指纹的各组成部分详情，返回 [(名称, 值), ...]。"""
    details = []
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        )
        guid, _ = winreg.QueryValueEx(key, "MachineGuid")
        winreg.CloseKey(key)
        details.append(("Machine GUID", str(guid).strip()))
    except Exception as e:
        details.append(("Machine GUID", f"获取失败: {e}"))

    try:
        import uuid as _uuid
        mac = _uuid.getnode()
        mac_str = ":".join("%02x" % ((mac >> i) & 0xFF) for i in range(40, -1, -8))
        details.append(("MAC 地址", mac_str))
    except Exception as e:
        details.append(("MAC 地址", f"获取失败: {e}"))

    try:
        r = subprocess.run(
            "vol C:", shell=True, capture_output=True, text=True,
            timeout=5, encoding="gbk", errors="ignore",
        )
        vol_info = (r.stdout or "").strip().replace("\n", " | ")
        details.append(("C盘卷信息", vol_info))
    except Exception as e:
        details.append(("C盘卷信息", f"获取失败: {e}"))

    try:
        details.append(("计算机名", os.environ.get("COMPUTERNAME", "unknown")))
    except Exception:
        details.append(("计算机名", "unknown"))

    return details


def read_activation_file(path: str) -> dict | None:
    """读取激活文件（JSON 或加密 .lic），返回字典或 None。"""
    if not os.path.isabs(path):
        path = os.path.join(BASE_DIR, path)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        # 先尝试解密 .lic
        data = decrypt_license(raw)
        if data:
            return data
        # 再尝试明文 JSON
        return json.loads(raw)
    except Exception:
        return None


# ======================================================================
# 授权记录本（SQLite，存 exe 同目录）
# ======================================================================
# 为什么要有它：以前签完授权码就没了，客户是谁、哪天到期全靠脑子记。
# 现在每签一次自动落一行记录，存在 exe 旁边的 license_data.db 里；
# 换电脑时把 exe 和这个 db 一起拷走即可。数据库只在本机使用，不上传。
DB_FILENAME = "license_data.db"


def _db_path() -> str:
    """记录数据库路径（始终与 exe 同目录）。"""
    return os.path.join(BASE_DIR, DB_FILENAME)


def _connect_db() -> sqlite3.Connection:
    """打开记录数据库；调用方负责 close。"""
    conn = sqlite3.connect(_db_path(), timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """建表（幂等，每次启动都调用）。"""
    conn = _connect_db()
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS customers ("
            " name TEXT PRIMARY KEY,"
            " contact TEXT NOT NULL DEFAULT '',"
            " note TEXT NOT NULL DEFAULT '',"
            " created_at TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS records ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " created_at TEXT NOT NULL,"
            " machine_code TEXT NOT NULL,"
            " customer TEXT NOT NULL DEFAULT '',"
            " license_id TEXT NOT NULL DEFAULT '',"
            " expire_date TEXT NOT NULL,"
            " auth_code TEXT NOT NULL,"
            " kind TEXT NOT NULL DEFAULT '授权码')"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_machine ON records(machine_code)"
        )
        conn.commit()
    finally:
        conn.close()


def upsert_customer(name: str, contact: str = "", note: str = ""):
    """新增/更新客户档案；本次留空的联系方式不会覆盖已有内容。"""
    name = (name or "").strip()
    if not name:
        return
    contact = (contact or "").strip()
    note = (note or "").strip()
    conn = _connect_db()
    try:
        row = conn.execute(
            "SELECT contact, note FROM customers WHERE name=?", (name,)
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE customers SET contact=?, note=? WHERE name=?",
                (contact or row["contact"], note or row["note"], name),
            )
        else:
            conn.execute(
                "INSERT INTO customers(name, contact, note, created_at) VALUES(?,?,?,?)",
                (name, contact, note, datetime.now().isoformat(timespec="seconds")),
            )
        conn.commit()
    finally:
        conn.close()


def get_customer(name: str) -> dict | None:
    """按名称取客户档案；不存在返回 None。"""
    name = (name or "").strip()
    if not name:
        return None
    conn = _connect_db()
    try:
        row = conn.execute(
            "SELECT name, contact, note FROM customers WHERE name=?", (name,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_customer_names() -> list:
    """客户名称列表（供下拉框候选）。"""
    conn = _connect_db()
    try:
        rows = conn.execute("SELECT name FROM customers ORDER BY name").fetchall()
        return [r["name"] for r in rows]
    finally:
        conn.close()


def add_record(machine_code: str, customer: str, license_id: str,
               expire_date: str, auth_code: str, kind: str):
    """新增一条签发记录。"""
    conn = _connect_db()
    try:
        conn.execute(
            "INSERT INTO records(created_at, machine_code, customer, license_id,"
            " expire_date, auth_code, kind) VALUES(?,?,?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), machine_code,
             customer or "", license_id or "", expire_date, auth_code, kind),
        )
        conn.commit()
    finally:
        conn.close()


def list_records(keyword: str = "") -> list:
    """按关键词查签发记录；关键词为空则返回全部。

    排序按到期日升序（永久授权排在最后），方便先看到快到期/已过期的。
    """
    sql = (
        "SELECT r.*, COALESCE(c.contact, '') AS contact, COALESCE(c.note, '') AS note"
        " FROM records r LEFT JOIN customers c ON c.name = r.customer"
    )
    params = []
    keyword = (keyword or "").strip()
    if keyword:
        like = "%" + keyword + "%"
        sql += (" WHERE r.machine_code LIKE ? OR r.customer LIKE ?"
                " OR r.license_id LIKE ?")
        params = [like, like, like]
    sql += " ORDER BY r.expire_date ASC, r.id DESC"
    conn = _connect_db()
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def get_record(record_id: int) -> dict | None:
    """按主键取一条记录。"""
    conn = _connect_db()
    try:
        row = conn.execute(
            "SELECT r.*, COALESCE(c.contact, '') AS contact, COALESCE(c.note, '') AS note"
            " FROM records r LEFT JOIN customers c ON c.name = r.customer"
            " WHERE r.id = ?", (record_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def delete_record(record_id: int):
    """删除一条签发记录（客户档案保留）。"""
    conn = _connect_db()
    try:
        conn.execute("DELETE FROM records WHERE id=?", (record_id,))
        conn.commit()
    finally:
        conn.close()


def days_left(expire_date: str):
    """剩余天数：永久返回 -1，解析失败返回 None。"""
    if (expire_date or "").upper() == "PERMANENT":
        return -1
    try:
        exp = datetime.strptime(expire_date[:10], "%Y-%m-%d").date()
    except ValueError:
        return None
    return (exp - datetime.now().date()).days


# ======================================================================
# 图形界面（原生 tkinter，不再启动浏览器）
# ======================================================================
class LicenseToolApp:
    """授权工具主窗口。"""

    PRESETS = [
        ("30 天", 30), ("90 天", 90), ("180 天", 180), ("1 年", 365),
        ("2 年", 730), ("3 年", 1095), ("5 年", 1825), ("永久", None),
    ]

    def __init__(self, root):
        self.root = root
        self.expire_value = ""        # 当前选择的到期值：YYYY-MM-DD 或 PERMANENT
        self.current_auth_code = ""   # 最近一次生成的授权码
        self.current_expire = ""      # 最近一次生成的到期值
        self.current_machine_code = ""  # 最近一次生成对应的机器码
        self.duration_buttons = {}    # 时长按钮：文字 -> 按钮对象
        self._build_window()
        self._build_ui()
        self._reload_customers()
        self._refresh_machine_info()
        self.refresh_records()
        self.root.after(400, self._startup_expiry_warning)

    # ------------------------------------------------------------------
    # 窗口与界面骨架
    # ------------------------------------------------------------------
    def _build_window(self):
        self.root.title("NTP 授权工具")
        self.root.geometry("980x720")
        self.root.minsize(900, 640)
        self.root.option_add("*Font", ("Microsoft YaHei UI", 10))

        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 16, "bold"))
        style.configure("Hint.TLabel", foreground="#6b7280",
                        font=("Microsoft YaHei UI", 9))
        style.configure("Ok.TLabel", foreground="#15803d",
                        font=("Microsoft YaHei UI", 9))
        style.configure("Err.TLabel", foreground="#b91c1c",
                        font=("Microsoft YaHei UI", 9))
        style.configure("Code.TLabel", font=("Consolas", 12, "bold"))
        style.configure("Treeview", rowheight=26)

    def _build_ui(self):
        header = ttk.Frame(self.root, padding=(16, 14, 16, 6))
        header.pack(fill="x")
        ttk.Label(header, text="NTP 授权工具", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="签发授权码 / .lic 文件 · 自动保存客户与签发记录 · 数据在本机 %s" % DB_FILENAME,
            style="Hint.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=(6, 16))
        self.tab_sign = ttk.Frame(self.notebook, padding=14)
        self.tab_records = ttk.Frame(self.notebook, padding=14)
        self.tab_local = ttk.Frame(self.notebook, padding=14)
        self.notebook.add(self.tab_sign, text="  签发授权  ")
        self.notebook.add(self.tab_records, text="  客户与记录  ")
        self.notebook.add(self.tab_local, text="  本机信息  ")
        self._build_sign_tab()
        self._build_records_tab()
        self._build_local_tab()

    # ------------------------------------------------------------------
    # 签发授权页
    # ------------------------------------------------------------------
    def _build_sign_tab(self):
        f = self.tab_sign

        ttk.Label(f, text="目标机器码（客户面板上可复制的机器码）").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(4, 0))
        self.var_machine = tk.StringVar()
        self.ent_machine = ttk.Entry(row, textvariable=self.var_machine,
                                     font=("Consolas", 11))
        self.ent_machine.pack(side="left", fill="x", expand=True, ipady=3)
        ttk.Button(row, text="清空", command=lambda: self.var_machine.set("")).pack(
            side="left", padx=(8, 0))
        ttk.Label(f, text="格式 XXXX-XXXX-XXXX-XXXX（16 位十六进制，横线可省略）",
                  style="Hint.TLabel").pack(anchor="w", pady=(4, 10))

        box = ttk.LabelFrame(f, text="授权时长", padding=10)
        box.pack(fill="x")
        grid = ttk.Frame(box)
        grid.pack(fill="x")
        for i, (label, days) in enumerate(self.PRESETS):
            b = tk.Button(
                grid, text=label, relief="flat", bg="#eef2ff", fg="#1f2937",
                activebackground="#dbeafe", cursor="hand2",
                command=lambda d=days, lb=label: self._select_duration(d, lb),
            )
            b.grid(row=i // 4, column=i % 4, sticky="ew", padx=4, pady=4)
            self.duration_buttons[label] = b
        for c in range(4):
            grid.columnconfigure(c, weight=1)

        date_row = ttk.Frame(box)
        date_row.pack(fill="x", pady=(8, 0))
        ttk.Label(date_row, text="自定义到期日").pack(side="left")
        self.var_date = tk.StringVar()
        ttk.Entry(date_row, textvariable=self.var_date, width=14).pack(
            side="left", padx=8)
        ttk.Button(date_row, text="使用该日期", command=self._use_custom_date).pack(
            side="left")
        self.lbl_duration = ttk.Label(box, text="请选择授权时长", style="Hint.TLabel")
        self.lbl_duration.pack(anchor="w", pady=(8, 0))

        meta = ttk.Frame(f)
        meta.pack(fill="x", pady=(12, 0))
        ttk.Label(meta, text="客户名称").grid(row=0, column=0, sticky="w", pady=4)
        self.var_customer = tk.StringVar()
        self.cbo_customer = ttk.Combobox(meta, textvariable=self.var_customer)
        self.cbo_customer.grid(row=0, column=1, sticky="ew", padx=(8, 16), pady=4)
        self.cbo_customer.bind("<<ComboboxSelected>>", self._on_customer_selected)
        ttk.Label(meta, text="授权编号").grid(row=0, column=2, sticky="w", pady=4)
        self.var_license_id = tk.StringVar()
        ttk.Entry(meta, textvariable=self.var_license_id).grid(
            row=0, column=3, sticky="ew", padx=(8, 0), pady=4)
        ttk.Label(meta, text="联系人/电话").grid(row=1, column=0, sticky="w", pady=4)
        self.var_contact = tk.StringVar()
        ttk.Entry(meta, textvariable=self.var_contact).grid(
            row=1, column=1, sticky="ew", padx=(8, 16), pady=4)
        ttk.Label(meta, text="备注").grid(row=1, column=2, sticky="w", pady=4)
        self.var_note = tk.StringVar()
        ttk.Entry(meta, textvariable=self.var_note).grid(
            row=1, column=3, sticky="ew", padx=(8, 0), pady=4)
        meta.columnconfigure(1, weight=1)
        meta.columnconfigure(3, weight=1)

        actions = ttk.Frame(f)
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(actions, text="生成授权码", command=self.generate_code).pack(
            side="left")
        ttk.Button(actions, text="生成并保存 .lic 文件",
                   command=self.generate_license_file).pack(side="left", padx=(10, 0))

        result_box = ttk.LabelFrame(f, text="生成结果", padding=10)
        result_box.pack(fill="both", expand=True, pady=(12, 0))
        self.txt_result = tk.Text(
            result_box, height=4, wrap="char", font=("Consolas", 11),
            relief="solid", borderwidth=1, bg="#f8fafc",
        )
        self.txt_result.pack(fill="both", expand=True)
        self.txt_result.configure(state="disabled")

        row2 = ttk.Frame(result_box)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Button(row2, text="复制授权码", command=self.copy_auth_code).pack(
            side="left")
        ttk.Button(row2, text="复制发送话术", command=self.copy_message).pack(
            side="left", padx=(8, 0))
        self.lbl_msg = ttk.Label(result_box, text="", style="Hint.TLabel",
                                 wraplength=880, justify="left")
        self.lbl_msg.pack(anchor="w", pady=(6, 0))

    # ------------------------------------------------------------------
    # 客户与记录页
    # ------------------------------------------------------------------
    def _build_records_tab(self):
        f = self.tab_records
        top = ttk.Frame(f)
        top.pack(fill="x")
        ttk.Label(top, text="搜索").pack(side="left")
        self.var_search = tk.StringVar()
        ent = ttk.Entry(top, textvariable=self.var_search, width=28)
        ent.pack(side="left", padx=8)
        ent.bind("<Return>", lambda e: self.refresh_records())
        ttk.Button(top, text="搜索 / 刷新", command=self.refresh_records).pack(
            side="left")
        ttk.Label(top, text="黄=30 天内到期，红=已过期；双击一行可续期",
                  style="Hint.TLabel").pack(side="left", padx=12)

        wrap = ttk.Frame(f)
        wrap.pack(fill="both", expand=True, pady=(8, 0))
        cols = ("expire", "left", "customer", "machine", "license_id", "created")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings",
                                 selectmode="browse")
        headings = {
            "expire": ("到期日", 110),
            "left": ("剩余", 80),
            "customer": ("客户", 150),
            "machine": ("机器码", 170),
            "license_id": ("授权编号", 120),
            "created": ("生成时间", 150),
        }
        for c in cols:
            text, width = headings[c]
            self.tree.heading(c, text=text)
            self.tree.column(c, width=width, anchor="w")
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.tag_configure("expired", foreground="#b91c1c")
        self.tree.tag_configure("soon", foreground="#b45309")
        self.tree.bind("<Double-1>", lambda e: self.load_selected_record())

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="载入到签发页（续期）",
                   command=self.load_selected_record).pack(side="left")
        ttk.Button(btns, text="复制选中授权码",
                   command=self.copy_selected_code).pack(side="left", padx=8)
        ttk.Button(btns, text="删除选中记录",
                   command=self.delete_selected_record).pack(side="left")
        self.lbl_records = ttk.Label(f, text="", style="Hint.TLabel",
                                     wraplength=900, justify="left")
        self.lbl_records.pack(anchor="w", pady=(6, 0))

    # ------------------------------------------------------------------
    # 本机信息页
    # ------------------------------------------------------------------
    def _build_local_tab(self):
        f = self.tab_local
        ttk.Label(f, text="本机机器码").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(4, 10))
        self.var_local_code = tk.StringVar(value="读取中…")
        ttk.Label(row, textvariable=self.var_local_code, style="Code.TLabel").pack(
            side="left")
        ttk.Button(row, text="复制",
                   command=lambda: self._copy(self.var_local_code.get(),
                                              "本机机器码已复制")).pack(
            side="left", padx=10)
        ttk.Button(row, text="刷新", command=self._refresh_machine_info).pack(
            side="left")

        ttk.Label(f, text="本机激活状态（读取本工具目录下的 activation.dat）").pack(
            anchor="w")
        self.lbl_local_status = ttk.Label(f, text="检测中…", wraplength=900,
                                          justify="left")
        self.lbl_local_status.pack(anchor="w", pady=(4, 8))
        ttk.Button(f, text="刷新状态", command=self.refresh_local_status).pack(
            anchor="w")

        ttk.Label(f, text="硬件指纹详情（用于排查机器码异常）",
                  style="Hint.TLabel").pack(anchor="w", pady=(14, 4))
        self.txt_hw = tk.Text(f, height=9, wrap="word", font=("Consolas", 9),
                              relief="solid", borderwidth=1, bg="#f8fafc")
        self.txt_hw.pack(fill="both", expand=True)
        self.txt_hw.configure(state="disabled")

    # ------------------------------------------------------------------
    # 通用小工具
    # ------------------------------------------------------------------
    def _set_msg(self, text: str, ok: bool = True):
        self.lbl_msg.configure(text=text, style="Ok.TLabel" if ok else "Err.TLabel")

    def _show_result(self, text: str, ok_msg: str):
        self.txt_result.configure(state="normal")
        self.txt_result.delete("1.0", "end")
        self.txt_result.insert("1.0", text)
        self.txt_result.configure(state="disabled")
        self._set_msg(ok_msg)

    def _copy(self, text: str, msg: str):
        if not text:
            self._set_msg("没有可复制的内容", ok=False)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()
        self._set_msg(msg)

    def _expire_text(self, expire: str) -> str:
        if (expire or "").upper() == "PERMANENT":
            return "永久有效"
        d = days_left(expire)
        return f"{expire}（剩余 {d} 天）" if d is not None else expire

    # ------------------------------------------------------------------
    # 时长选择与校验
    # ------------------------------------------------------------------
    def _select_duration(self, days, label):
        for lb, btn in self.duration_buttons.items():
            selected = lb == label
            btn.configure(bg="#2563eb" if selected else "#eef2ff",
                          fg="#ffffff" if selected else "#1f2937")
        if days is None:
            self.expire_value = "PERMANENT"
            self.lbl_duration.configure(text="已选择：永久授权（不过期）",
                                        style="Ok.TLabel")
            self.var_date.set("")
        else:
            d = datetime.now().date() + timedelta(days=days)
            self.expire_value = d.strftime("%Y-%m-%d")
            self.lbl_duration.configure(
                text=f"已选择：{label}（到期 {self.expire_value}）",
                style="Ok.TLabel")
            self.var_date.set(self.expire_value)
        self._set_msg("")

    def _use_custom_date(self):
        text = self.var_date.get().strip()
        try:
            d = datetime.strptime(text, "%Y-%m-%d").date()
        except ValueError:
            self._set_msg("日期格式应为 YYYY-MM-DD，例如 2027-12-31", ok=False)
            return
        if d <= datetime.now().date():
            self._set_msg("到期日必须晚于今天", ok=False)
            return
        for btn in self.duration_buttons.values():
            btn.configure(bg="#eef2ff", fg="#1f2937")
        self.expire_value = d.strftime("%Y-%m-%d")
        self.lbl_duration.configure(text=f"已选择：自定义（到期 {self.expire_value}）",
                                    style="Ok.TLabel")
        self._set_msg("")

    def _validated_machine_code(self):
        raw = (self.var_machine.get().replace("-", "")
               .replace(" ", "").strip().upper())
        if len(raw) != 16 or any(c not in "0123456789ABCDEF" for c in raw):
            self._set_msg("机器码应为 16 位十六进制（4 组 4 字符），请检查后重试",
                          ok=False)
            return None
        mc = f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"
        self.var_machine.set(mc)
        return mc

    def _validated_expire(self):
        if not self.expire_value:
            self._set_msg("请先选择授权时长", ok=False)
            return None
        return self.expire_value

    # ------------------------------------------------------------------
    # 生成授权码 / .lic
    # ------------------------------------------------------------------
    def generate_code(self):
        mc = self._validated_machine_code()
        if not mc:
            return
        expire = self._validated_expire()
        if not expire:
            return
        try:
            code = generate_auth_code(mc, expire)
        except (ValueError, RuntimeError) as e:
            self._set_msg(f"生成失败：{e}", ok=False)
            return
        self.current_auth_code = code
        self.current_expire = expire
        self.current_machine_code = mc
        self._show_result(
            f"授权码：\n{code}\n\n到期：{self._expire_text(expire)}",
            "授权码已生成，并已存入「客户与记录」",
        )
        self._save_current_record(code, "授权码")

    def generate_license_file(self):
        mc = self._validated_machine_code()
        if not mc:
            return
        expire = self._validated_expire()
        if not expire:
            return
        path = filedialog.asksaveasfilename(
            parent=self.root, title="保存授权文件", initialdir=BASE_DIR,
            initialfile=_default_license_filename(mc, expire),
            defaultextension=".lic",
            filetypes=[("授权文件", "*.lic"), ("所有文件", "*.*")],
        )
        if not path:
            return
        try:
            code = save_license_file(
                path, mc, expire,
                license_id=self.var_license_id.get().strip(),
                customer=self.var_customer.get().strip(),
            )
        except (ValueError, RuntimeError, OSError) as e:
            self._set_msg(f"生成失败：{e}", ok=False)
            return
        self.current_auth_code = code
        self.current_expire = expire
        self.current_machine_code = mc
        self._show_result(
            f"授权文件：\n{path}\n\n授权码（备查）：\n{code}\n\n"
            f"到期：{self._expire_text(expire)}",
            f"授权文件已保存，并已存入「客户与记录」",
        )
        self._save_current_record(code, ".lic 文件")

    def _save_current_record(self, auth_code: str, kind: str):
        customer = self.var_customer.get().strip()
        try:
            upsert_customer(customer, self.var_contact.get(), self.var_note.get())
            add_record(self.current_machine_code, customer,
                       self.var_license_id.get().strip(),
                       self.current_expire, auth_code, kind)
            self._reload_customers()
            self.refresh_records()
        except Exception as e:
            # 授权本身已生成成功，记录失败只提示，不影响交给客户使用
            self._set_msg(f"授权已生成，但记录保存失败：{e}", ok=False)

    def copy_auth_code(self):
        self._copy(self.current_auth_code, "授权码已复制到剪贴板")

    def copy_message(self):
        if not self.current_auth_code:
            self._set_msg("请先生成授权码", ok=False)
            return
        customer = self.var_customer.get().strip() or "（未填写）"
        text = (
            "【NTP 服务端授权】\n"
            f"客户：{customer}\n"
            f"机器码：{self.current_machine_code}\n"
            f"有效期：{self._expire_text(self.current_expire)}\n"
            f"授权码：\n{self.current_auth_code}\n\n"
            "激活方法：打开服务端面板 → 授权激活页面 → 粘贴授权码 → 提交。\n"
            "如使用 .lic 文件：放到服务端程序目录后重启服务即可自动激活。"
        )
        self._copy(text, "发送话术已复制，可直接粘贴给客户")

    # ------------------------------------------------------------------
    # 客户与记录
    # ------------------------------------------------------------------
    def _reload_customers(self):
        try:
            self.cbo_customer.configure(values=list_customer_names())
        except Exception:
            pass

    def _on_customer_selected(self, event=None):
        row = get_customer(self.var_customer.get())
        if row:
            self.var_contact.set(row["contact"])
            self.var_note.set(row["note"])

    def refresh_records(self):
        if not hasattr(self, "tree"):
            return
        rows = list_records(self.var_search.get())
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        expired = soon = 0
        for r in rows:
            d = days_left(r["expire_date"])
            if d is None:
                left_text, tags = "未知", ()
            elif d == -1:
                left_text, tags = "永久", ()
            elif d < 0:
                left_text, tags = "已过期", ("expired",)
                expired += 1
            elif d <= 30:
                left_text, tags = f"{d} 天", ("soon",)
                soon += 1
            else:
                left_text, tags = f"{d} 天", ()
            expire_text = ("永久" if (r["expire_date"] or "").upper() == "PERMANENT"
                           else r["expire_date"])
            self.tree.insert(
                "", "end", iid=str(r["id"]),
                values=(expire_text, left_text, r["customer"] or "-",
                        r["machine_code"], r["license_id"] or "-",
                        r["created_at"][:19].replace("T", " ")),
                tags=tags,
            )
        self.lbl_records.configure(
            text=f"共 {len(rows)} 条记录；已过期 {expired} 条，30 天内到期 {soon} 条。"
                 f"数据保存在 {_db_path()}")

    def _selected_record(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先在列表里选中一条记录", parent=self.root)
            return None
        return get_record(int(sel[0]))

    def load_selected_record(self):
        r = self._selected_record()
        if not r:
            return
        self.var_machine.set(r["machine_code"])
        self.var_customer.set(r["customer"])
        self.var_license_id.set(r["license_id"])
        self.var_contact.set(r["contact"])
        self.var_note.set(r["note"])
        self.expire_value = ""
        for btn in self.duration_buttons.values():
            btn.configure(bg="#eef2ff", fg="#1f2937")
        self.lbl_duration.configure(text="请重新选择授权时长（续期）",
                                    style="Hint.TLabel")
        self.notebook.select(self.tab_sign)
        self._set_msg(f"已载入 {r['customer'] or r['machine_code']} 的记录，"
                      "请选择新的授权时长后生成")

    def copy_selected_code(self):
        r = self._selected_record()
        if not r:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(r["auth_code"])
        self.root.update()
        messagebox.showinfo("已复制", "授权码已复制到剪贴板", parent=self.root)

    def delete_selected_record(self):
        r = self._selected_record()
        if not r:
            return
        if not messagebox.askyesno(
            "删除记录",
            f"确定删除这条签发记录吗？\n\n客户：{r['customer'] or '-'}\n"
            f"机器码：{r['machine_code']}",
            parent=self.root,
        ):
            return
        delete_record(r["id"])
        self.refresh_records()
        self._set_msg("记录已删除")

    def _startup_expiry_warning(self):
        """启动时汇总提示已过期 / 30 天内到期的授权。"""
        rows = list_records("")
        expired = [r for r in rows
                   if (d := days_left(r["expire_date"])) is not None and d < 0]
        soon = [r for r in rows
                if (d := days_left(r["expire_date"])) is not None and 0 <= d <= 30]
        if not expired and not soon:
            return
        parts = []
        if expired:
            parts.append(f"已过期 {len(expired)} 条")
        if soon:
            parts.append(f"30 天内到期 {len(soon)} 条")
        if messagebox.askyesno(
            "授权到期提醒",
            "、".join(parts) + "\n\n是否打开「客户与记录」查看？",
            parent=self.root,
        ):
            self.notebook.select(self.tab_records)

    # ------------------------------------------------------------------
    # 本机信息
    # ------------------------------------------------------------------
    def _refresh_machine_info(self):
        self.var_local_code.set(get_machine_code())
        details = "\n".join(f"{k}：{v}" for k, v in get_fingerprint_details())
        self.txt_hw.configure(state="normal")
        self.txt_hw.delete("1.0", "end")
        self.txt_hw.insert("1.0", details)
        self.txt_hw.configure(state="disabled")
        self.refresh_local_status()

    def refresh_local_status(self):
        path = os.path.join(BASE_DIR, "activation.dat")
        data = read_activation_file(path)
        if not data:
            self.lbl_local_status.configure(
                text="未激活（本工具目录下没有 activation.dat，属正常现象）",
                style="Err.TLabel")
            return
        if data.get("machine_code") != get_machine_code():
            self.lbl_local_status.configure(
                text="激活文件与当前机器不匹配（activation.dat 属于另一台机器）",
                style="Err.TLabel")
            return
        valid, msg, _ = verify_auth_code(
            get_machine_code(), data.get("auth_code", ""))
        self.lbl_local_status.configure(
            text=msg, style="Ok.TLabel" if valid else "Err.TLabel")


def _hide_own_console():
    """双击运行时隐藏本进程的控制台黑窗。

    只在控制台里只有本进程时隐藏：若用户是在 cmd/PowerShell 里运行，
    控制台上还挂着终端进程（数量 > 1），此时不动它，避免把用户终端藏掉。
    """
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        hwnd = k32.GetConsoleWindow()
        if not hwnd:
            return
        pids = (ctypes.c_uint * 8)()
        if k32.GetConsoleProcessList(pids, 8) <= 1:
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # 0 = SW_HIDE
    except Exception:
        pass


def start_gui():
    """启动原生窗口（无参数双击时进入）。"""
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # 高分屏下字体更清晰
    except Exception:
        pass
    _hide_own_console()  # 双击时藏掉多余的黑窗；命令行模式走不到这里
    root = tk.Tk()
    try:
        init_db()
    except Exception as e:
        messagebox.showerror(
            "NTP 授权工具",
            f"无法创建授权记录数据库：\n{_db_path()}\n\n{e}\n\n"
            "请把本程序放到有写入权限的目录（例如桌面）再运行。",
            parent=root,
        )
        root.destroy()
        return
    LicenseToolApp(root)
    root.mainloop()


# ======================================================================
# 命令行入口
# ======================================================================
def _default_license_filename(machine_code: str, expire_date: str) -> str:
    """生成默认 License 文件名：NTP_Server_<机器码>_<到期日>.lic"""
    mc = clean_code(machine_code)
    expire_part = expire_date.replace("-", "")
    return f"NTP_Server_{mc}_{expire_part}.lic"


def cli_main():
    """命令行入口：处理 --machine-code / --gen-auth-code / --gen-license-file / --verify 等参数。"""
    ap = argparse.ArgumentParser(
        description="NTP 授权码 / License 文件生成工具（窗口 + 命令行双模式）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  license_tool.exe --machine-code
  license_tool.exe --gen-auth-code "A1B2-C3D4-E5F6-7890" --expire 2027-12-31
  license_tool.exe --gen-auth-code "A1B2-C3D4-E5F6-7890" --permanent
  license_tool.exe --gen-license-file "A1B2-C3D4-E5F6-7890" --expire 2027-12-31 --output xxx.lic
  license_tool.exe --verify
  license_tool.exe --info activation.dat

无参数双击运行本程序，将打开图形化授权工具窗口。
""",
    )
    ap.add_argument("--machine-code", action="store_true",
                    help="显示本机机器码")
    ap.add_argument("--fingerprint", action="store_true",
                    help="显示本机硬件指纹详情")
    ap.add_argument("--gen-auth-code", metavar="MACHINE_CODE",
                    help="根据机器码生成授权码")
    ap.add_argument("--gen-license-file", metavar="MACHINE_CODE",
                    help="根据机器码生成加密 .lic 授权文件")
    ap.add_argument("--expire", metavar="YYYY-MM-DD",
                    help="授权到期日期（与 --gen-* 配合使用）")
    ap.add_argument("--permanent", action="store_true",
                    help="生成永久授权码/文件")
    ap.add_argument("--output", metavar="FILE",
                    help="输出文件路径（默认按规则生成）")
    ap.add_argument("--license-id", metavar="ID", default="",
                    help="授权编号（写入 License 文件，可选）")
    ap.add_argument("--customer", metavar="NAME", default="",
                    help="客户名称（写入 License 文件，可选）")
    ap.add_argument("--verify", action="store_true",
                    help="验证本机是否已激活")
    ap.add_argument("--info", metavar="FILE",
                    help="查看激活文件内容（支持 .lic 加密文件或明文 JSON）")
    args = ap.parse_args()

    # ---- 显示本机机器码/硬件指纹 ----
    if args.machine_code or args.fingerprint:
        print(f"{'='*56}")
        print("本机机器码")
        print(f"{'='*56}")
        for name, val in get_fingerprint_details():
            print(f"  {name:14s}: {val}")
        mc = get_machine_code()
        print(f"  {'机器码':14s}: {mc}")
        print(f"{'='*56}")
        print("请将上述机器码发送给授权码生成方以获取授权码。")
        print(f"{'='*56}")
        return

    # ---- 生成授权码 ----
    if args.gen_auth_code:
        machine_code = args.gen_auth_code.strip()
        if args.permanent:
            expire_date = "PERMANENT"
        elif args.expire:
            expire_date = args.expire
            try:
                datetime.strptime(expire_date, "%Y-%m-%d")
            except ValueError:
                print(f"[错误] 日期格式不正确: {expire_date}")
                sys.exit(1)
        else:
            print("[错误] 需要 --expire 或 --permanent")
            sys.exit(1)
        try:
            auth_code = generate_auth_code(machine_code, expire_date)
        except (ValueError, RuntimeError) as e:
            print(f"[错误] {e}")
            sys.exit(1)
        print(f"\n{'='*56}")
        print("授权码已生成")
        print(f"{'='*56}")
        print(f"  机器码:   {machine_code}")
        print(f"  到期日期: {expire_date}")
        print(f"  授权码:   {auth_code}")
        print(f"{'='*56}\n")
        return

    # ---- 生成 License 文件 ----
    if args.gen_license_file:
        machine_code = args.gen_license_file.strip()
        if args.permanent:
            expire_date = "PERMANENT"
        elif args.expire:
            expire_date = args.expire
            try:
                datetime.strptime(expire_date, "%Y-%m-%d")
            except ValueError:
                print(f"[错误] 日期格式不正确: {expire_date}")
                sys.exit(1)
        else:
            print("[错误] 需要 --expire 或 --permanent")
            sys.exit(1)
        output = args.output
        if not output:
            output = _default_license_filename(machine_code, expire_date)
        if not os.path.isabs(output):
            output = os.path.join(BASE_DIR, output)
        try:
            auth_code = save_license_file(
                output, machine_code, expire_date,
                license_id=args.license_id, customer=args.customer
            )
        except (ValueError, RuntimeError) as e:
            print(f"[错误] {e}")
            sys.exit(1)
        print(f"\n{'='*56}")
        print("授权文件已生成")
        print(f"{'='*56}")
        print(f"  机器码:   {machine_code}")
        print(f"  到期日期: {expire_date}")
        print(f"  授权码:   {auth_code}")
        print(f"  文件路径: {output}")
        print(f"{'='*56}\n")
        return

    # ---- 验证本机激活状态 ----
    if args.verify:
        path = os.path.join(BASE_DIR, "activation.dat")
        if not os.path.exists(path):
            print("[未激活] 激活文件不存在")
            print(f"  本机机器码: {get_machine_code()}")
            return
        data = read_activation_file(path)
        if not data:
            print("[未激活] 激活文件格式错误")
            return
        mc = get_machine_code()
        saved_mc = data.get("machine_code", "")
        if saved_mc != mc:
            print("[失败] 机器码不匹配")
            print(f"  激活文件: {saved_mc}")
            print(f"  本机:     {mc}")
            return
        auth_code = data.get("auth_code", "")
        valid, msg, _ = verify_auth_code(mc, auth_code)
        if valid:
            print(f"[通过] {msg}")
            print(f"  授权码:   {auth_code}")
            print(f"  激活时间: {data.get('activated_at', '?')}")
        else:
            print(f"[失败] {msg}")
            print(f"  授权码:   {auth_code}")
        return

    # ---- 查看激活文件 ----
    if args.info:
        path = args.info
        if not os.path.isabs(path):
            path = os.path.join(BASE_DIR, path)
        if not os.path.exists(path):
            print(f"[错误] 激活文件不存在: {path}")
            return
        data = read_activation_file(path)
        if not data:
            print("[错误] 无法读取激活文件（格式错误或解密失败）")
            return
        print(f"{'='*56}")
        print(f"激活文件: {path}")
        print(f"{'='*56}")
        for k, v in data.items():
            print(f"  {k:14s}: {v}")
        mc = data.get("machine_code", "")
        ac = data.get("auth_code", "")
        if mc and ac:
            valid, msg, _ = verify_auth_code(mc, ac)
            print(f"  {'验证结果':14s}: {'通过' if valid else '失败'} - {msg}")
        print(f"{'='*56}")
        return

    ap.print_help()


def main():
    """程序入口：有参数走命令行，无参数打开窗口。"""
    if len(sys.argv) > 1:
        cli_main()
        return
    start_gui()


if __name__ == "__main__":
    main()
