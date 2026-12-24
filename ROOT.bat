@echo off
setlocal EnableExtensions
title Quest 3S - One-click root (CVE-2026-143204)

set "PS=powershell.exe"
where pwsh.exe >nul 2>nul && set "PS=pwsh.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0src\quest3s_oneclick.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo Quest 3S root finished. Run: adb shell whoami
) else (
    echo Quest 3S root failed. Read the message above, reboot the headset, then run this file again.
)
pause
exit /b %RC%
