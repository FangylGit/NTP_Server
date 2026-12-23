#!/bin/sh
# 停止已运行的实例（读取 PID 文件，先 SIGTERM 优雅退出，超时再 SIGKILL）
# 用法：sudo sh stop.sh [安装目录]
INSTALL_DIR="${1:-${INSTALL_DIR:-/opt/win_ntp_server}}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$INSTALL_DIR/app" || exit 1
export PYTHONPATH="$INSTALL_DIR/vendor${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON_BIN" "$INSTALL_DIR/app/ntp_server.py" --config "$INSTALL_DIR/app/config.ini" --stop
