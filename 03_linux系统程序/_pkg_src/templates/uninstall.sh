#!/bin/sh
# NTP_Server Linux 卸载脚本
# 用法：sudo sh uninstall.sh
# 默认删除安装目录；如需保留配置与统计数据：sudo KEEP_DATA=1 sh uninstall.sh
set -e

if [ "$(id -u)" -ne 0 ]; then
    echo "请以 root 身份运行：sudo sh uninstall.sh" >&2
    exit 1
fi

INSTALL_DIR="${INSTALL_DIR:-/opt/win_ntp_server}"
SERVICE_NAME="win-ntp-server"

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$SERVICE_NAME.service" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME.service" 2>/dev/null || true
fi
rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
fi

if [ "$KEEP_DATA" = "1" ]; then
    echo "服务已卸载，保留数据目录：$INSTALL_DIR"
else
    rm -rf "$INSTALL_DIR"
    echo "服务已卸载，并删除目录：$INSTALL_DIR"
fi
