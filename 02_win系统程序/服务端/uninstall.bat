@echo off
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo 需要管理员权限，正在自动提权...
    powershell -Command "Start-Process cmd -ArgumentList '/c \"\"%~dp0install_service.exe\" --uninstall\"' -Verb RunAs -WorkingDirectory '%~dp0'" 2>nul
    exit /b
)
"%~dp0install_service.exe" --uninstall
:: install_service.exe 自带 15 秒倒计时自动关闭，此处无需 pause
