# NTP_Server Linux 版使用手册

## 1. 适用环境

| 项目 | 要求 |
|---|---|
| 架构 | x86_64 |
| 系统 | 带 systemd 的常见 Linux 发行版（Ubuntu / Debian / openEuler / CentOS 等） |
| glibc | 2.28 及以上（离线依赖 `cryptography` 为 manylinux_2_28 构建） |
| Python | 3.9 及以上（命令 `python3` 可用） |
| 权限 | 安装与运行需 root（绑定 123 端口、校准系统时钟） |
| 离线依赖 | 安装包 `vendor/` 已内置 cryptography 48.0.1，无需联网安装 Python 包 |

## 2. 安装 / 卸载

```bash
tar -xzf NTP_Server_2.0.1_linux.tar.gz
cd NTP_Server_2.0.1_linux
sudo sh install.sh                 # 默认安装到 /opt/win_ntp_server
# 可选：sudo INSTALL_DIR=/opt/ntp PYTHON_BIN=/usr/bin/python3.12 sh install.sh
```

安装脚本会：
1. 复制程序到安装目录的 `app/`（含 `客户端工具/NTPClient.zip`、`升级包/NTPClient.exe`），离线依赖到 `vendor/`（保留已有 `config.ini`）；
2. 生成并启用 systemd 服务 `/etc/systemd/system/win-ntp-server.service`；
3. 启动服务并设为开机自启。

首次登录（面板默认 `https://<本机IP>:18080`，自签证书浏览器首次访问需确认信任）：

- 用户名：`admin`
- 初始口令：首次启动随机生成，保存在 `/opt/win_ntp_server/app/admin_initial_password.txt`（仅 root 可读，首次登录强制改密成功后自动删除）

卸载：

```bash
sudo sh uninstall.sh               # 停止服务并删除安装目录
sudo KEEP_DATA=1 sh uninstall.sh   # 仅卸载服务，保留配置与统计数据
```

## 3. 手动启停 / 状态 / 日志

```bash
sudo sh start.sh                   # 前台启动（无 systemd 或排障用）
sudo sh stop.sh                    # 停止已运行实例
sh status.sh                       # 查看状态
tail -f /opt/win_ntp_server/app/logs/ntp_server.log
```

## 4. 授权（与 Windows 版共用同一授权体系）

- Linux 机器码 = `SHA256("/etc/machine-id | MAC | 主机名")` 前 16 位（形如 `XXXX-XXXX-XXXX-XXXX`）。
- 查看机器码（先完成安装）：

```bash
cd /opt/win_ntp_server/app
PYTHONPATH=/opt/win_ntp_server/vendor python3 ntp_server.py --show-machine-code
```

  未激活时面板登录页/激活页也会显示本机机器码。
- 把机器码发给授权方，用 `04_授权工具` 里的授权工具（Windows 版 `license_tool.exe` 或
  `python license_tool.py`）录入该机器码并签发授权码 / `.lic` 文件；
- 打开面板 `https://<本机IP>:18080/activate` 完成激活（默认 HTTPS 自签证书；如需 HTTP 在 `app/config.ini` 设 `tls_enabled = false` 并重启服务）；试用期规则与 Windows 版一致。

## 5. 系统时钟校准（Linux 原生实现）

- 大步进（偏差 > `clock_step_threshold`）：调用 `clock_settime(CLOCK_REALTIME)` 直接校正；
- 小偏差：调用 `adjtime()` 让内核平滑微调（Linux 内核最大 500ppm，无时间跳变）；
- 停止微调/进程退出：调用 `adjtime(0)` 取消未完成的平滑修正；
- 需要 root（或 `CAP_SYS_TIME`），无权限时仅对外授时使用 `_time_offset` 补偿，本机系统时钟不会被改。

## 6. 与 Windows 版的差异（Linux 限制）

| 项目 | Linux 表现 |
|---|---|
| 服务安装/自启 | 使用 `install.sh` + systemd（原 install_service.exe / 计划任务不适用） |
| 面板「重启服务」 | 由 systemd `Restart=always` 拉起；手动 start.sh 运行时点重启会停机，需手动启动 |
| 配置机密加密 | 无 DPAPI，`config.ini` 机密以 `clr::` 明文保存，已自动 `chmod 600`（仅 root 可读写） |
| TLS 私钥权限 | `chmod 600`（替代 Windows ACL） |
| 机器指纹 | `/etc/machine-id + MAC + 主机名`（Windows 机器码算法保持不变） |
| Windows 事件日志 | 不支持（日志写 `app/logs/ntp_server.log`） |
| ARP 邻居表 MAC 发现 | 降级为空（不影响 NTP/面板/统计） |
| 客户端工具 NTPClient | 仅 Windows 版客户端；Linux 包已内置 `app/客户端工具/NTPClient.zip` 与 `app/升级包/NTPClient.exe`，面板「客户端下载」与 OTA 升级可直接使用 |
| GPS/北斗串口参考源 | 需目标机自行提供 `pyserial`（安装包未内置，可选功能） |

## 7. 防火墙与端口

默认端口：`UDP 123`（NTP）、`TCP 18080`（面板）。如启用防火墙请放行，例如：

```bash
# firewalld（openEuler/CentOS）
firewall-cmd --permanent --add-port=123/udp --add-port=18080/tcp && firewall-cmd --reload
# ufw（Ubuntu/Debian）
ufw allow 123/udp && ufw allow 18080/tcp
```

## 8. 配置文件

`/opt/win_ntp_server/app/config.ini`（首次安装为出厂模板，与 Windows 交付配置一致）。
修改后可重启服务生效：`systemctl restart win-ntp-server`。
