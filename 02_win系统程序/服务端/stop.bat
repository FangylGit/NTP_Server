@echo off
"%~dp0ntp_server.exe" --stop
echo.
echo 15 秒后自动关闭（按任意键立即退出） ...
timeout /t 15 >nul
