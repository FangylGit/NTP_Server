@echo off
:: 检查管理员权限，不足则自动提权
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo 需要管理员权限，正在自动提权...
    powershell -Command "Start-Process cmd -ArgumentList '/c \"\"%~dp0install_service.exe\" --install\"' -Verb RunAs -WorkingDirectory '%~dp0'" 2>nul
    if %errorLevel% neq 0 (
        echo.
        echo [错误] 无法自动提权，请右键此文件选择"以管理员身份运行"
        echo 15 秒后自动关闭（按任意键立即退出） ...
        timeout /t 15 >nul
    )
    exit /b
)
echo 即将安装局域网 NTP 授时服务器，将从 config.ini 读取端口与 Modbus 配置。
"%~dp0install_service.exe" --install
:: install_service.exe 自带 15 秒倒计时自动关闭，此处无需 pause
