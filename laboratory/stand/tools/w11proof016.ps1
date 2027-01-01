$ErrorActionPreference = "Stop"
$Error.Clear()
$root=Join-Path $lab "private\soc52"
if(!(Get-Acl -LiteralPath $root).AreAccessRulesProtected -and !(Get-Acl -LiteralPath (Join-Path $lab "private")).AreAccessRulesProtected){throw 'Missing ACL'}
$dest=Join-Path $root ("w11-"+[DateTime]::UtcNow.ToString('yyyyMMddHHmmss'))
if(Test-Path -LiteralPath $dest){throw 'Existing Windows capture'}
[void][IO.Directory]::CreateDirectory($dest)
[void][IO.Directory]::CreateDirectory("$dest\logs")
$path=Join-Path $dest 'check.txt'
function Write-QASummary([string]$Message){[IO.File]::AppendAllText($path,$Message+[Environment]::NewLine,[Text.UTF8Encoding]::new($false));Write-Output $Message}
Write-QASummary "start $([DateTime]::UtcNow.ToString('o'))"
$version=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
if([int]$version.CurrentBuild -lt 22000){throw 'Windows 11 required'}
Write-QASummary "Windows 11 $($version.DisplayVersion) $($version.CurrentBuild).$($version.UBR)"
function Get-SocServiceState {
 $svc=Get-CimInstance Win32_Service -Filter "Name='WazuhSvc'"
 if(!$svc -or $svc.State -ne 'Running'){throw 'External service unavailable'}
 return "$($svc.ProcessId)|$($svc.State)|$($svc.StartMode)"
}
$st=Get-SocServiceState
Copy-Item -LiteralPath 'agents\windows\usb\usb-storage.ps1','agents\windows\password\collect-password-audit.ps1','agents\windows\password\PasswordAudit.Native.cs' -Destination $dest
$winPS="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
& $rtkExe bypass "$winPS" -NoProfile -NonInteractive -File "$dest\collect-password-audit.ps1" -SelfTest *> "$dest\self.txt"
if($LASTEXITCODE){throw 'Local self test'}
Write-QASummary "Collector self-test OK"
& $rtkExe bypass "$winPS" -NoProfile -NonInteractive -File "$dest\collect-password-audit.ps1" -OutputDirectory "$dest\logs" *> "$dest\audit.txt"
if($LASTEXITCODE){throw 'Local audit'}
Write-QASummary "Collector snapshot OK"
& $rtkExe bypass "$winPS" -NoProfile -NonInteractive -File "$dest\usb-storage.ps1" -Once *> "$dest\usb.txt"
if($LASTEXITCODE){throw 'Local USB'}
Write-QASummary "USB metadata OK"
$rows=[System.Collections.Generic.List[string]]::new()
foreach($channel in "System","Application","Security"){
 try{
  $events=@(Get-WinEvent -LogName $channel -MaxEvents 5 -ErrorAction Stop)
  if(!$events.Count){throw 'No records'}
 }catch{
  if($channel -ne "Security"){throw}
  Write-QASummary "Security unavailable $($_.Exception.GetType().Name)"
  continue
 }
 foreach($event in $events){
  $system=@{channel=$channel;eventID=$event.Id;providerName=$event.ProviderName;systemTime=$event.TimeCreated.ToUniversalTime().ToString('o');eventRecordID=$event.RecordId}
  $rows.Add((@{metadata_only=$true;win=@{system=$system}}|ConvertTo-Json -Depth 4 -Compress))
 }
 Write-QASummary "Read $channel $($events.Count)"
}
[IO.File]::WriteAllLines("$dest\logs\events.jsonl",$rows,[Text.UTF8Encoding]::new($false))
Write-QASummary "Windows metadata $($rows.Count) without message or user"
if($st -ne (Get-SocServiceState)){throw 'Service state changed'}
& $rtkExe bypass $py -B -u "$lab\w11proof016.py" "$dest" *> "$dest\upload.log"
if($LASTEXITCODE){throw 'Review W11 proof'}
if($st -ne (Get-SocServiceState)){throw 'Agent state changed'}
Write-QASummary "Agent PID and state unchanged"
Write-QASummary "end $([DateTime]::UtcNow.ToString('o')) exit 0"
Write-Output (Split-Path -Path $dest -Leaf)