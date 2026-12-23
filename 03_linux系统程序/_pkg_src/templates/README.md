# NTP_Server Linux 版（源码运行包）

本目录是 Windows 版 NTP_Server 的 Linux 适配版本，面向 **通用 systemd x86_64** 环境
（Ubuntu / Debian / openEuler / CentOS 等，glibc >= 2.28，Python 3.9 及以上）。

## 快速安装

```bash
tar -xzf NTP_Server_<版本>_linux.tar.gz
cd NTP_Server_<版本>_linux
sudo sh install.sh
```

- 默认安装目录：`/opt/win_ntp_server`
- 自定义目录：`sudo INSTALL_DIR=/opt/ntp sh install.sh`
- 指定解释器：`sudo PYTHON_BIN=/usr/bin/python3.12 sh install.sh`

安装完成后：`systemctl status win-ntp-server`，面板 `https://<本机IP>:18080`（默认 HTTPS 自签证书；用户名 `admin`，初始口令见 `/opt/win_ntp_server/app/admin_initial_password.txt`，首次登录强制改密）。

详细说明见 `使用手册_Linux.md`。
