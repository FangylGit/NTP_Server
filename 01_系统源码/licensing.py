# -*- coding: utf-8 -*-
# ======================================================================
# 【给新手的白话说明】判断"这台机器有没有授权"
# ======================================================================
# 什么时候用到：程序启动时检查一次；之后后台线程每隔一段时间再查一次，
# 快到期时提前提醒；用户在面板上输入授权码激活时也走这里。
# 大致流程：根据这台电脑的硬件信息算出一串"机器码" → 拿用户提供的授权码
# 和机器码核对 → 对得上就把激活信息存成 activation.dat → 以后每次启动
# 读这个文件，确认还在有效期内。
# 三个分支要分清（对应下面代码里的 if / else）：
#   · 已正式激活：正常开全部服务。
#   · 还没激活但在试用期（默认 24 小时）：能用，但会不断提醒去激活。
#   · 试用期也过了：只留网页面板让人去激活，NTP 报时等服务会停掉。
# 关键变量：_activated 记"能不能用"，_in_grace 记"是不是在试用期"。
# 授权码的算法不在这个文件，在 license_crypto.py（两边必须用同一套）。
# ======================================================================
"""机器指纹与授权域（P3 拆分）：激活、24 小时试用期、运行中到期检测与到期前提醒。

本模块由 ntp_server.py 拆分而来，是**同一个进程内的一个域**，不是独立服务。

■ 本域负责什么
  围绕"这台机器有没有授权"的一整套判定：
    · 机器指纹 —— 由主板/CPU 等信息生成，授权码与机器码绑定；
    · 激活 —— 校验授权码、落盘 activation.dat、扫描目录下的授权文件；
    · 试用期 —— 未激活时有 24 小时免授权试用，到期即停授时服务（但保留面板以便激活）；
    · 到期检测 —— 运行中定期检查；到期前 30/7/1 天各告警一次（每档只提醒一次）。

■ 与其它域的关系
  · 授权码的**签名与加解密算法**在 `license_crypto.py`，被本模块与授权工具
    （`04_授权工具/license_tool.py`）两端共用 —— 改算法必须两端一起改，否则互相验不过。
  · 到期时调主模块的 `stop_services_on_license_expiry()`（它要关 NTP / relay / Modbus
    三个域的 socket，是跨域编排，属组合根职责，故留在主模块）。
  · modbus 域读 `_activated` 与 `license_days_left()` 判断时间质量是否降级。

■ 一个刻意的取舍
  试用期到期后**停止授时服务，但保留 HTTP 面板** —— 用户还能打开面板输授权码激活，
  不必远程登录服务器。所以 `_LICENSE_STOPPED` 只通知主循环，不动 `_running`。

■ 与主模块的约定（详见 alarm.py 文件头的完整说明）
  1) 本域状态在本文件内是普通模块级全局；**域外一律以 `licensing.xxx` 访问** ——
     `_activated` 尤其危险：主模块若留一份，modbus 域读到的永远是"未激活"，
     时间质量提示恒定降级，而授权明明是有效的（零报错）；
  2) 仍留在主模块的东西一律按属性写 `ns.xxx`；
  3) `import ntp_server as ns` 是循环引用，靠主模块的模块别名守卫成立；
     **不得在导入期访问 ns 的任何属性**。
"""
import hashlib  # 机器指纹摘要
import json  # 试用期文件与激活信息的序列化
import logging
import os  # 授权文件与试用期文件的路径处理
import re  # 授权码格式清洗
import subprocess  # 读取机器指纹（主板/CPU 序列号）
import threading  # 试用期到期事件与激活锁
import time  # 试用期时间戳与到期判定
import util_time  # M9：时间格式化单一真源（fmt_dt 等，替代散落 strftime）
from datetime import datetime  # 到期时间的格式化展示
import license_crypto  # 授权码校验、授权文件读取、机器码（两端共用同一份实现）
from license_crypto import verify_auth_code, load_license_file  # 常用函数直接引入，调用处更简洁

import alarm  # 授权到期前 30/7/1 天各提醒一次
import ntp_server as ns  # 主模块（遗留状态与函数按属性访问；详见文件头约定）
import tamper  # 巡检时顺带检测系统时钟是否被外部改动（双锚点状态归时钟防篡改域）


def get_machine_fingerprint() -> str:
    """获取本机硬件指纹（实现见 license_crypto，与授权工具共用同一份）。"""
    return license_crypto.get_machine_fingerprint()

def get_machine_code() -> str:
    """从硬件指纹生成人类可读的机器码 (XXXX-XXXX-XXXX-XXXX)。

    算法唯一真源在 license_crypto：授权工具与服务端必须算出同一个码，
    否则签发的授权绑定错误机器码，现场怎么重签都激活不了。
    """
    return license_crypto.get_machine_code()

def license_days_left() -> int:
    """计算授权剩余天数；永久授权返回 -1，未激活/试用/解析失败返回 None。

    供面板展示、/metrics 指标与到期前主动提醒共用。
    """
    expire = _activation_info.get("expire_date", "")
    if expire == "PERMANENT":
        return -1  # 永久授权
    if not expire:
        return None  # 无到期信息
    try:
        exp_dt = datetime.strptime(expire[:10], "%Y-%m-%d")
    except ValueError:
        return None
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    return (exp_dt - today).days

def _check_license_expiry_reminder():
    """授权到期前主动提醒：剩余 30/7/1 天时各告警一次（每档只报一次）。

    设计原则：
    - 每档阈值只触发一次，记录在 _license_warned 集合中；
    - 续期/重新激活（save_activation）时清空集合，重新按新到期日提醒；
    - 永久授权与试用期不触发（试用期有独立的到期停止逻辑）。
    """
    if _in_grace:
        return  # 试用期单独处理，不参与授权到期提醒
    days = license_days_left()
    if days is None or days < 0:
        return  # 无到期信息或永久授权
    for threshold in (30, 7, 1):  # 遍历三个提醒档位
        if days <= threshold and threshold not in _license_warned:
            _license_warned.add(threshold)  # 标记该档已提醒
            alarm.trigger_alarm("WARNING", "授权即将到期",
                          f"授权剩余 {days} 天（到期日 {_activation_info.get('expire_date', '?')}），"
                          f"请及时联系供应商续期")

# ----------------------------------------------------------------------
# 给新手：程序启动和定时巡检时都会调它，回答"现在能不能正常提供报时"。
# 判断顺序：读 activation.dat → 核对机器码是不是这台机器、授权码有没有
# 过期 → 都通过就设 _activated=True；否则看看目录里有没有 .lic 文件可以
# 直接激活 → 再不行就检查 24 小时试用期还剩不剩。
# 结果只有三种：正式激活、试用期内可用、完全不可用（只留网页去激活）。
# ----------------------------------------------------------------------
def check_activation() -> bool:
    """检查是否已激活（从 activation.dat 读取）。

    未授权时提供 24 小时试用期（grace period），期间允许 NTP/Modbus 服务运行。
    试用期从首次启动开始计算，到期后自动停止服务。
    """
    global _activated, _activation_info, _in_grace, _grace_started, _grace_until
    path = ns.cfg.get("activation_file", os.path.join(ns.BASE_DIR, "activation.dat"))
    if not os.path.isabs(path):
        path = os.path.join(ns.BASE_DIR, path)

    # 先尝试读取正式授权
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = None

        if data:
            # 验证机器码是否匹配当前机器
            mc = get_machine_code()
            if data.get("machine_code") == mc:
                valid, msg, expire_date = ns.verify_auth_code(mc, data.get("auth_code", ""))
                if valid:
                    _activated = True  # 是否已通过授权激活
                    _in_grace = False  # 已正式授权，不再处于试用期
                    _activation_info = data  # 激活详情字典，供面板和日志展示
                    _activation_info["expire_date"] = expire_date
                    _activation_info["message"] = msg
                    # 升级兼容：旧版 activation.dat 没有授权编号/客户名称，从目录下的
                    # .lic 文件补齐（只补展示字段）；补齐后回写，使升级一次到位，
                    # 后续启动不再依赖该 .lic 文件驻留在目录中。
                    if _backfill_license_meta(_activation_info):
                        try:  # 回写失败不影响启动，最坏情况是下次启动再补一次
                            payload = {k: v for k, v in _activation_info.items() if k != "message"}
                            with open(path, "w", encoding="utf-8") as f:
                                json.dump(payload, f, ensure_ascii=False, indent=2)  # 将 Python 对象序列化为 JSON 写入文件
                        except Exception as e:
                            logging.warning("回写激活信息失败: %s", e)
                    _clear_grace()  # 正式授权后清理试用记录
                    logging.info("授权已激活: %s", msg)
                    return True
                else:
                    _activated = False  # 是否已通过授权激活
                    _activation_info = {"message": msg, "expire_date": expire_date}  # 激活详情字典，供面板和日志展示
                    logging.warning("授权验证失败: %s", msg)

    # 未读到有效 activation.dat：尝试 *.lic 授权文件
    license_data = _scan_license_files()
    if license_data:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(license_data, f, ensure_ascii=False, indent=2)
            _activated = True  # 是否已通过授权激活
            _in_grace = False  # 已正式授权，不再处于试用期
            _activation_info = license_data  # 激活详情字典，供面板和日志展示
            _clear_grace()  # 正式授权后清理试用记录
            logging.info("通过 License 文件激活: %s", license_data.get("message"))
            return True
        except Exception as e:
            logging.error("写入 activation.dat 失败: %s", e)

    # 未正式授权：进入 24 小时试用期
    now = time.time()
    started, until = _load_grace()
    if started <= 0 or until <= 0:
        # 首次启动：创建试用记录
        started = now
        until = now + _GRACE_PERIOD_SECONDS
        _save_grace(started, until)  # 保存试用期记录
        logging.info("首次启动，进入 %d 小时免授权试用期，到期时间: %s",
                     _GRACE_PERIOD_SECONDS // 3600,
                     util_time.fmt_dt(until))

    _grace_started = started  # 试用期开始时间戳
    _grace_until = until  # 试用期到期时间戳
    if now < until:
        _activated = True  # 试用期内视为已激活，允许 NTP/Modbus 启动
        _in_grace = True  # 标记为试用期模式
        remaining = int(until - now)
        _activation_info = {
            "message": f"免授权试用期，剩余 {remaining // 3600} 小时 { (remaining % 3600) // 60 } 分钟",
            "expire_date": util_time.fmt_dt(until),
        }
        logging.warning("当前处于免授权试用期，到期时间: %s",
                        util_time.fmt_dt(until))
        return True

    # 试用期已过期
    _activated = False  # 试用期已结束，停止服务
    _in_grace = False  # 试用期结束
    _activation_info = {
        "message": "免授权试用期已到期，请输入授权码激活",
        "expire_date": util_time.fmt_dt(until),
    }
    logging.error("免授权试用期已到期，服务已停止。请访问面板激活授权。")
    return False

def save_activation(auth_code: str, expire_date: str,
                    license_id: str | None = None, customer: str | None = None):
    """保存激活信息到文件。

    license_id / customer 是 .lic 授权文件里的两个**展示字段**（由授权工具填写
    「授权编号」「客户名称」），面板「授权管理」需要显示它们。授权码本身不携带
    这两个信息，所以约定：

      · 传 None   —— 本次不携带该信息（授权码激活 / 续期）→ 沿用已有的，避免续期把
                     客户信息抹掉；
      · 传字符串  —— 以本次为准（.lic 文件激活，含空串即生成时未填）。

    两者只影响展示：授权有效性、到期日、机器码绑定一律仍由 auth_code 决定。
    """
    global _activated, _activation_info, _in_grace  # 声明操作模块级全局变量（须在读取 _activation_info 之前）
    with _lic_lock:  # L3：与 check_license_expiry 共用写锁，防跨线程竞态
        path = ns.cfg.get("activation_file", os.path.join(ns.BASE_DIR, "activation.dat"))
        if not os.path.isabs(path):
            path = os.path.join(ns.BASE_DIR, path)

        prior = _activation_info if isinstance(_activation_info, dict) else {}  # 本次保存前的激活详情（用于续期时沿用展示字段）
        data = {
            "machine_code": get_machine_code(),
            "auth_code": auth_code,
            "expire_date": expire_date,
            "activated_at": datetime.now().isoformat(),
            # 展示字段：None 表示本次未携带 → 沿用旧值（详见函数文档）
            "license_id": prior.get("license_id", "") if license_id is None else license_id,
            "customer": prior.get("customer", "") if customer is None else customer,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)  # 将 Python 对象序列化为 JSON 写入文件

        _activated = True  # 是否已通过授权激活
        _in_grace = False  # 已正式授权，不再是试用期
        _activation_info = data  # 激活详情字典，供面板和日志展示
        _activation_info["message"] = "授权有效"
        _license_warned.clear()  # 新激活/续期：重置到期提醒档位，按新到期日重新提醒
        _clear_grace()  # 激活成功后清理试用记录
        # 故障闭环：续期成功后，"授权即将到期"的条件已解除，发一条恢复通知。
        # 无进行中告警时不发（首次激活走不到这里，故不会凭空冒出"已恢复"）。
        try:
            alarm.clear_alarm("授权即将到期",
                              f"授权已续期，新到期日 {expire_date or '永久'}")
        except Exception:
            pass

def check_license_expiry():
    """定期检查授权是否已过期（运行中到期检测）。

    如果授权在运行期间过期，更新状态以便仪表盘显示"已过期"。
    试用期到期时，停止 NTP/Modbus 服务但保留 HTTP 面板。
    """
    global _activated, _activation_info, _in_grace, _grace_until

    with _lic_lock:  # L3：与 activate_license 共用写锁，防跨线程竞态
        # 试用期检查：到期即停止服务
        if _in_grace and _grace_until > 0:
            if time.time() >= _grace_until:
                ns.stop_services_on_license_expiry()  # 停止 NTP/Modbus 服务
                _activation_info = {
                    "message": "免授权试用期已到期，请输入授权码激活",
                    "expire_date": util_time.fmt_dt(_grace_until),
                }
                return
            # 未到期，更新剩余时间提示
            remaining = int(_grace_until - time.time())
            _activation_info["message"] = f"免授权试用期，剩余 {remaining // 3600} 小时 { (remaining % 3600) // 60 } 分钟"
            _activation_info["expire_date"] = util_time.fmt_dt(_grace_until)
            return

        if not _activated:
            return  # 未激活，无需检查

        mc = get_machine_code()
        auth_code = _activation_info.get("auth_code", "")
        if not auth_code:
            return

        valid, msg, expire_date = ns.verify_auth_code(mc, auth_code)
        if not valid:
            logging.warning("授权已过期: %s — 请尽快续期！", msg)
            ns.stop_services_on_license_expiry()  # 授权到期停止服务
            prior_meta = _activation_info if isinstance(_activation_info, dict) else {}  # 保留原展示字段（授权编号/客户名称）
            _activation_info = {  # 激活详情字典，供面板和日志展示
                "machine_code": mc,
                "auth_code": auth_code,
                "expire_date": expire_date,
                "message": msg,
                # 到期只影响是否可用，不该顺手把客户信息从面板上抹掉
                "license_id": prior_meta.get("license_id", ""),
                "customer": prior_meta.get("customer", ""),
            }
        else:
            # 更新剩余天数显示
            _activation_info["message"] = msg
            _activation_info["expire_date"] = expire_date
            # 授权到期前主动提醒（剩余 30/7/1 天各告警一次）
            _check_license_expiry_reminder()

def grace_watcher():
    """后台线程：每分钟检查一次试用期/授权是否到期，到期则停止服务。"""
    while not _LICENSE_STOPPED.is_set():
        try:
            check_license_expiry()  # 检查授权/试用期状态
            tamper.check_clock_tamper()  # 检查系统时钟是否被外部修改（每分钟一次）
        except Exception as e:
            logging.warning("授权检查异常: %s", e)
        # 每分钟检查一次
        if _LICENSE_STOPPED.wait(60):
            break  # 退出循环

def _grace_file_path() -> str:
    """返回试用记录文件路径（放在 activation.dat 同级目录，名称为 .grace.json）"""
    path = ns.cfg.get("activation_file", os.path.join(ns.BASE_DIR, "activation.dat"))
    if not os.path.isabs(path):
        path = os.path.join(ns.BASE_DIR, path)
    return os.path.join(os.path.dirname(path), ".grace.json")

def _load_grace() -> tuple:
    """读取试用期记录。

    返回 (started: float, until: float)。文件不存在或损坏返回 (0, 0)。
    """
    path = _grace_file_path()
    if not os.path.exists(path):
        return 0.0, 0.0
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return float(data.get("started", 0)), float(data.get("until", 0))
    except Exception:
        return 0.0, 0.0

def _save_grace(started: float, until: float):
    """保存试用期记录。"""
    path = _grace_file_path()
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"started": started, "until": until, "machine_code": get_machine_code()},  # 将 Python 对象序列化为 JSON 写入文件
                      f, ensure_ascii=False, indent=2)  # 将 Python 对象序列化为 JSON 写入文件
    except Exception as e:
        logging.warning("保存试用期记录失败: %s", e)

def _clear_grace():
    """清除试用期记录（激活成功后清理）。"""
    path = _grace_file_path()
    try:
        if os.path.exists(path):
            os.remove(path)  # 删除文件
    except Exception:
        pass

def _scan_license_files() -> dict | None:
    """扫描 BASE_DIR 下的 *.lic 授权文件，返回第一个有效且未过期的 License 数据。

    优先使用修改时间最新的 .lic 文件。License 文件由 license_tool 生成，内容经
    HMAC-CTR 混淆并附带 MAC 认证，需通过 license_crypto.decrypt_license 解密。
    """
    mc = get_machine_code()
    candidates = []
    try:
        for fn in os.listdir(ns.BASE_DIR):
            if fn.lower().endswith(".lic"):
                candidates.append(os.path.join(ns.BASE_DIR, fn))
    except Exception:
        return None
    if not candidates:
        return None

    # 优先使用最新修改的文件
    candidates.sort(key=os.path.getmtime, reverse=True)
    for path in candidates:
        data = ns.load_license_file(path)
        if not data:
            logging.warning("License 文件无法解密或格式错误: %s", path)
            continue
        saved_mc = data.get("machine_code", "")
        if saved_mc != mc:
            logging.warning("License 文件机器码不匹配: %s (文件=%s, 本机=%s)", path, saved_mc, mc)
            continue
        auth_code = data.get("auth_code", "")
        valid, msg, expire_date = ns.verify_auth_code(mc, auth_code)
        if valid:
            data["expire_date"] = expire_date
            data["message"] = msg
            data["license_file"] = os.path.basename(path)
            logging.info("License 文件验证通过: %s — %s", path, msg)
            return data
        else:
            logging.warning("License 文件无效或已过期: %s — %s", path, msg)
    return None

def _backfill_license_meta(info: dict) -> bool:
    """用 BASE_DIR 下的 .lic 文件补齐授权编号 / 客户名称，返回是否补填到内容。

    用途是**升级兼容**：1.4.5 及更早版本的 `activation.dat` 只存 4 个键，没有
    license_id / customer，升级后直接读旧文件会让面板这两项空着。此处从同机器码
    的有效 .lic 文件里取回。

    边界（重要）：只补这两个展示字段。授权码、到期日、是否已激活一律仍以
    activation.dat 为准 —— 不能因为目录里放了个别的 lic 就把授权状态改掉。
    """
    if info.get("license_id") and info.get("customer"):  # 两项都有，无需回填
        return False
    lic = _scan_license_files()  # 扫描并解密 BASE_DIR 下的 .lic（同机器码 + 未过期才会返回）
    if not lic:  # 目录下没有可用 lic：保持原样
        return False
    filled = False  # 是否补填到内容
    for key in ("license_id", "customer"):  # 只处理这两个展示字段
        if not info.get(key) and lic.get(key):  # 旧文件缺、lic 里有 → 补上
            info[key] = lic[key]  # 写入激活详情（供面板读取）
            filled = True  # 标记已补填
    if filled:  # 补填成功时留一条日志，便于现场核对升级结果
        logging.info("已从 License 文件补齐授权编号/客户名称（仅展示字段）")
    return filled

# 24 小时免授权试用（Grace Period）
_GRACE_PERIOD_SECONDS = 24 * 3600   # 免授权试用期时长（24 小时）

_LICENSE_STOPPED = threading.Event()  # 试用期到期后通知主循环退出的事件

# 激活状态全局变量
_activated = False          # 是否已授权激活（影响 NTP 服务是否启动）

# 激活信息字典（授权码类型/到期时间/机器码等）
_activation_info = {}      # 激活详情 {"auth_code": str, "expire_date": str, "activated_at": str, "message": str}

_lic_lock = threading.Lock()  # L3：授权状态写锁，防止 activate_license 与 check_license_expiry 跨线程竞态

_grace_started = 0                # 试用期开始时间戳（Unix）

# 试用期截止时间戳（time.time()，到期后 _in_grace=False）
_grace_until = 0                  # 试用期到期时间戳（Unix）

# 是否在试用期宽限期内（True=还剩 X 小时试用期）
_in_grace = False                 # 当前是否处于试用期内

# 是否已经输出过授权过期/试用期告警日志（防止刷屏）
_license_warned = set()           # 已告警过的授权到期提醒阈值（30/7/1 天），新激活时重置
