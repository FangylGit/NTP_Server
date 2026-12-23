@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo 需要管理员权限启动 NTP 服务（绑定 123 端口）...
    powershell -Command "Start-Process cmd -ArgumentList '/c \"\"%~dp0ntp_server.exe\"\"' -Verb RunAs -WorkingDirectory '%~dp0'" 2>nul
    exit /b
)
start /b "" "%~dp0ntp_server.exe"
echo NTP 服务器已在后台启动，请访问 https://localhost:18080 （默认自签 HTTPS；如配置 tls_enabled=false 请改用 http）
echo 15 秒后自动关闭（按任意键立即退出） ...
timeout /t 15 >nul
