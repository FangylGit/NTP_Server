#!/bin/sh
# 查看服务状态：优先 systemctl，其次看 PID 文件与进程
INSTALL_DIR="${1:-${INSTALL_DIR:-/opt/win_ntp_server}}"
SERVICE_NAME="win-ntp-server"
if command -v systemctl >/dev/null 2>&1; then
    systemctl status "$SERVICE_NAME.service" --no-pager || true
    exit 0
fi
PIDFILE="$INSTALL_DIR/app/logs/ntp_server.pid"
if [ -f "$PIDFILE" ]; then
    PID=$(cat "$PIDFILE" 2>/dev/null)
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        echo "WIN NTP Server 正在运行：PID=$PID"
        exit 0
    fi
fi
echo "WIN NTP Server 未运行"
exit 1
