@echo off
"%SystemRoot%\System32\OpenSSH\ssh.exe" -F NUL -o ConnectTimeout=8 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=%~dp0known_hosts" -i "%~dp0qa_rsa" qa@10.77.40.49
