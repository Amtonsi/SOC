@echo off
setlocal
"%SystemRoot%\System32\OpenSSH\ssh.exe" -F NUL -o ConnectTimeout=10 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=%~dp0known_hosts" -i "%~dp0qa_rsa" qa@10.77.40.49 "cat /etc/centos-release && sudo -n docker version --format '{{.Server.Version}}' && sudo -n docker compose version && sudo -n /opt/soc/healthcheck.sh --wait 180"
set "result=%errorlevel%"
if /i not "%~1"=="-Check" pause
exit /b %result%
