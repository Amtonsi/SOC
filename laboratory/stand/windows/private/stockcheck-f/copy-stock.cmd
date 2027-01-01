@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "SRC=%~dp0"
set "DEST=C:\Program Files\ossec-agent"
if not exist "%SRC%group-ar.conf" exit /b 37
if not exist "%SRC%group-agent.conf" exit /b 37
if not exist "%SRC%group-cis_apache2224_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_debian_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_mysql5-6_community_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_mysql5-6_enterprise_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_rhel5_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_rhel6_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_rhel7_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_rhel_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_sles11_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_sles12_linux_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_win2012r2_domainL1_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_win2012r2_domainL2_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_win2012r2_memberL1_rcl.txt" exit /b 37
if not exist "%SRC%group-cis_win2012r2_memberL2_rcl.txt" exit /b 37
if not exist "%SRC%group-rootkit_files.txt" exit /b 37
if not exist "%SRC%group-rootkit_trojans.txt" exit /b 37
if not exist "%SRC%group-system_audit_rcl.txt" exit /b 37
if not exist "%SRC%group-system_audit_ssh.txt" exit /b 37
if not exist "%SRC%group-win_applications_rcl.txt" exit /b 37
if not exist "%SRC%group-win_audit_rcl.txt" exit /b 37
if not exist "%SRC%group-win_malware_rcl.txt" exit /b 37
if not exist "%SRC%group-merged.mg" exit /b 37
if not exist "%DEST%\shared\" mkdir "%DEST%\shared"
if not exist "%DEST%\shared\" exit /b 38
copy /y /b "%SRC%group-ar.conf" "%DEST%\shared\ar.conf" >nul || exit /b 39
copy /y /b "%SRC%group-agent.conf" "%DEST%\shared\agent.conf" >nul || exit /b 39
copy /y /b "%SRC%group-cis_apache2224_rcl.txt" "%DEST%\shared\cis_apache2224_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_debian_linux_rcl.txt" "%DEST%\shared\cis_debian_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_mysql5-6_community_rcl.txt" "%DEST%\shared\cis_mysql5-6_community_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_mysql5-6_enterprise_rcl.txt" "%DEST%\shared\cis_mysql5-6_enterprise_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_rhel5_linux_rcl.txt" "%DEST%\shared\cis_rhel5_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_rhel6_linux_rcl.txt" "%DEST%\shared\cis_rhel6_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_rhel7_linux_rcl.txt" "%DEST%\shared\cis_rhel7_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_rhel_linux_rcl.txt" "%DEST%\shared\cis_rhel_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_sles11_linux_rcl.txt" "%DEST%\shared\cis_sles11_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_sles12_linux_rcl.txt" "%DEST%\shared\cis_sles12_linux_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_win2012r2_domainL1_rcl.txt" "%DEST%\shared\cis_win2012r2_domainL1_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_win2012r2_domainL2_rcl.txt" "%DEST%\shared\cis_win2012r2_domainL2_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_win2012r2_memberL1_rcl.txt" "%DEST%\shared\cis_win2012r2_memberL1_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-cis_win2012r2_memberL2_rcl.txt" "%DEST%\shared\cis_win2012r2_memberL2_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-rootkit_files.txt" "%DEST%\shared\rootkit_files.txt" >nul || exit /b 39
copy /y /b "%SRC%group-rootkit_trojans.txt" "%DEST%\shared\rootkit_trojans.txt" >nul || exit /b 39
copy /y /b "%SRC%group-system_audit_rcl.txt" "%DEST%\shared\system_audit_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-system_audit_ssh.txt" "%DEST%\shared\system_audit_ssh.txt" >nul || exit /b 39
copy /y /b "%SRC%group-win_applications_rcl.txt" "%DEST%\shared\win_applications_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-win_audit_rcl.txt" "%DEST%\shared\win_audit_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-win_malware_rcl.txt" "%DEST%\shared\win_malware_rcl.txt" >nul || exit /b 39
copy /y /b "%SRC%group-merged.mg" "%DEST%\shared\merged.mg" >nul || exit /b 39
exit /b 0
