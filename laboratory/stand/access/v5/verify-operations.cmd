@echo off
setlocal
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "%~dp0verify-operations.ps1"
set "rc=%errorlevel%"
if /i not "%~1"=="-Check" pause
exit /b %rc%
