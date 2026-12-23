@echo off
rem ============================================================
rem  NTP Time Sync Setup for Windows (Windows Time service / w32time)
rem  Sets the NTP server address(es) and the automatic sync interval.
rem  Supports REDUNDANCY: specify two servers separated by a comma,
rem  and w32time will fail over automatically if one goes down.
rem  Run as Administrator (right-click -> "Run as administrator").
rem ============================================================

rem ---- EDIT THE TWO VALUES BELOW ----
set NTP_SERVER=192.168.1.10,192.168.1.11
set SYNC_INTERVAL=3600
rem ------------------------------------
rem  NTP_SERVER     : NTP server(s), comma-separated (two = redundant)
rem  SYNC_INTERVAL  : auto-sync interval in seconds (3600 = 1 hour)

set W32TM=%SystemRoot%\System32\w32tm.exe

rem --- require administrator privileges ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Please run this script as Administrator.
    pause
    exit /b 1
)

rem --- sanity check ---
if not exist "%W32TM%" (
    echo [ERROR] w32tm.exe not found. Windows Time service is unavailable.
    pause
    exit /b 1
)

rem w32tm separates multiple peers with SPACE, so convert commas to spaces
set NTP_LIST=%NTP_SERVER:,= %
echo Configuring NTP server(s) : %NTP_LIST%
echo Auto-sync interval        : %SYNC_INTERVAL% seconds
echo.

rem 1) Point the client at the NTP server(s) (multiple = automatic failover)
"%W32TM%" /config /manualpeerlist:"%NTP_LIST%" /syncfromflags:manual /update
if errorlevel 1 echo [WARN] w32tm /config failed.

rem 2) Set the poll interval (seconds) via the registry
reg add "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient" /v SpecialPollInterval /t REG_DWORD /d %SYNC_INTERVAL% /f >nul
if errorlevel 1 echo [WARN] Failed to set SpecialPollInterval.

rem 3) Restart the Windows Time service to apply changes
net stop w32time >nul 2>&1
net start w32time >nul 2>&1

rem 4) Force an immediate resync
"%W32TM%" /resync /force

echo.
echo Done. Current status:
"%W32TM%" /query /status
pause
