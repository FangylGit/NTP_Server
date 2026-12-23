@echo off
chcp 65001 >nul
echo ============================================
echo   NTP_Server 构建发布脚本
echo ============================================
echo.
REM 用 PATH 中的 python 启动构建脚本即可：build_release.py 会自行挑选 32 位解释器并打包
REM 如系统 Python 不在 PATH，可用环境变量 WIN_NTP_LAUNCH_PYTHON 指定启动解释器路径
set "PY=python"
if defined WIN_NTP_LAUNCH_PYTHON set "PY=%WIN_NTP_LAUNCH_PYTHON%"
if "%~1"=="" (
    echo 未指定版本级别，默认使用 patch
    echo.
    "%PY%" "%~dp001_系统源码/build_release.py" patch
) else (
    "%PY%" "%~dp001_系统源码/build_release.py" %1
)
pause
