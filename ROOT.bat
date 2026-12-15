@echo off
setlocal EnableExtensions
title Bingsu - Quest 3 one-click root

set "PS=powershell.exe"
where pwsh.exe >nul 2>nul && set "PS=pwsh.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0src\bingsu_oneclick.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo Bingsu finished. Proof is printed above.
) else (
    echo Bingsu failed. Read the message above, reboot the headset, then run this file again.
)
pause
exit /b %RC%
