#!/bin/sh
# 前台手动启动（无 systemd 或排障时使用）；正常部署推荐用 systemd 服务
# 用法：sudo sh start.sh [安装目录]
INSTALL_DIR="${1:-${INSTALL_DIR:-/opt/win_ntp_server}}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
cd "$INSTALL_DIR/app" || exit 1
export PYTHONPATH="$INSTALL_DIR/vendor${PYTHONPATH:+:$PYTHONPATH}"
exec "$PYTHON_BIN" "$INSTALL_DIR/app/ntp_server.py" --config "$INSTALL_DIR/app/config.ini" "$@"
