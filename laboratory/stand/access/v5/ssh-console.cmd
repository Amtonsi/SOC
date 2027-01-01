@echo off
setlocal
if /i "%~1"=="-Check" (
  "%SystemRoot%\System32\OpenSSH\ssh.exe" -F NUL -o ConnectTimeout=8 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=%~dp0console_known_hosts" -i "%~dp0console_qa_rsa" qa@10.77.40.33 "hostname && sudo -n /opt/soc-console/health.sh"
) else (
  "%SystemRoot%\System32\OpenSSH\ssh.exe" -F NUL -o ConnectTimeout=8 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=%~dp0console_known_hosts" -i "%~dp0console_qa_rsa" qa@10.77.40.33
)
exit /b %errorlevel%
