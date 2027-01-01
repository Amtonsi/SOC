@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "%~dp0verify-console.ps1"
set "rc=%errorlevel%"
if /i not "%~1"=="-Check" pause
exit /b %rc%
