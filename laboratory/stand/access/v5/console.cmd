@echo off
setlocal
if /i "%~1"=="-Check" (
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "%~dp0console.ps1" -Check
) else (
  "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File "%~dp0console.ps1"
)
set "rc=%errorlevel%"
if not "%rc%"=="0" if /i not "%~1"=="-Check" pause
exit /b %rc%
