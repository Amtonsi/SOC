@echo off
"%SystemRoot%\System32\OpenSSH\ssh.exe" -F NUL -o ConnectTimeout=8 -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=%~dp0relay_known_hosts" -i "%~dp0relay_qa_rsa" qa@10.77.40.20
