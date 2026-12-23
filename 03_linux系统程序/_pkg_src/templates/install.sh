#!/bin/sh
# NTP_Server Linux 安装脚本（通用 systemd x86_64）
# 用法：sudo sh install.sh
# 可选环境变量：
#   INSTALL_DIR=/opt/win_ntp_server   安装目录（默认 /opt/win_ntp_server）
#   PYTHON_BIN=/usr/bin/python3       Python 解释器（默认 python3，要求 3.9 及以上）
set -e

if [ "$(id -u)" -ne 0 ]; then
    echo "请以 root 身份运行：sudo sh install.sh" >&2
    exit 1
fi

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INSTALL_DIR="${INSTALL_DIR:-/opt/win_ntp_server}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
SERVICE_NAME="win-ntp-server"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "未找到 Python 解释器：$PYTHON_BIN，请先安装 Python 3.9 及以上版本" >&2
    exit 1
fi
if ! "$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "Python 版本过低：$("$PYTHON_BIN" -V 2>&1)，需要 3.9 及以上" >&2
    exit 1
fi

echo "[1/4] 复制程序到 $INSTALL_DIR"
mkdir -p "$INSTALL_DIR/app" "$INSTALL_DIR/vendor" "$INSTALL_DIR/app/logs"

# 升级安装时保留现场 config.ini（先备份，复制后还原）
KEEP_CFG=""
if [ -f "$INSTALL_DIR/app/config.ini" ]; then
    KEEP_CFG="$INSTALL_DIR/app/config.ini.keep.$$"
    cp -p "$INSTALL_DIR/app/config.ini" "$KEEP_CFG"
fi
cp -a "$SRC_DIR/app/." "$INSTALL_DIR/app/"
if [ -n "$KEEP_CFG" ]; then
    mv -f "$KEEP_CFG" "$INSTALL_DIR/app/config.ini"
fi
cp -a "$SRC_DIR/vendor/." "$INSTALL_DIR/vendor/" 2>/dev/null || true
chmod 600 "$INSTALL_DIR/app/config.ini"

echo "[2/4] 生成 systemd 服务单元 /etc/systemd/system/${SERVICE_NAME}.service"
cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=WIN NTP Server (LAN NTP time server)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR/app
Environment=PYTHONPATH=$INSTALL_DIR/vendor
Environment=PYTHONUNBUFFERED=1
Environment=NTP_LINUX_SUPERVISED=1
ExecStart=$PYTHON_BIN $INSTALL_DIR/app/ntp_server.py --config $INSTALL_DIR/app/config.ini
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

echo "[3/4] 注册并启动服务"
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME.service"
    systemctl restart "$SERVICE_NAME.service" || {
        echo "警告：服务启动失败，请执行 journalctl -u $SERVICE_NAME 查看原因" >&2
    }
else
    echo "警告：未找到 systemctl，无法注册服务；可手动运行 sh start.sh $INSTALL_DIR" >&2
fi

echo "[4/4] 完成"
echo "  服务状态：systemctl status $SERVICE_NAME"
echo "  服务日志：tail -f $INSTALL_DIR/app/logs/ntp_server.log"
echo "  管理面板：https://<本机IP>:18080  （用户名 admin；初始口令见 $INSTALL_DIR/app/admin_initial_password.txt，首次登录强制改密）"
echo "  防火墙请放行：UDP 123（NTP）、TCP 18080（面板）"
