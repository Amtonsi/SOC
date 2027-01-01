param([Parameter(Mandatory)][ValidateSet('xp','w7clone','w10')][string]$VM)
$ErrorActionPreference="Stop"
$root="F:\SOC-QA-016\windows\private"
$proof=Join-Path $PSScriptRoot 'private\soc52\acceptance\enrollment'
$ticket=Get-Content -LiteralPath (Join-Path $proof "$VM-issue.json") -Raw -Encoding utf8 | ConvertFrom-Json
$result=Join-Path $proof "$VM-retired.json"
if((Test-Path -LiteralPath $result) -or !$ticket.unique -or $ticket.shared_secret -or !$ticket.media -or $ticket.cache -or $ticket.asset -ne "arm-$($ticket.agent)"){throw "Ticket or destination"}
$spec=@{'xp'='xpkit';'w7clone'='w7ekit';'w10'='w10kit'}
$known=@{'xp'='SOC-XP-QA';'w7clone'='SOC-W7-QA';'w10'='SOC-W10-QA'}
$directory=Join-Path $root $spec[$VM]
$owner=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sid=[System.Security.Principal.SecurityIdentifier]
function Test-SocPrivateLocation([string]$Item){
 if([IO.Path]::GetFullPath($Item) -cne $Item -or (Resolve-Path -LiteralPath $Item).Path -cne $Item -or (Get-Item -LiteralPath $Item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Location"}
 $acl=Get-Acl -LiteralPath $Item
 foreach($entry in $acl.GetAccessRules($true,$true,$sid)){
   if($entry.IdentityReference.Value -notin $owner.Value,'S-1-5-18' -or $entry.AccessControlType -ne 'Allow'){throw "Directory permission"}
 }
}
foreach($item in "F:\SOC-QA-016","F:\SOC-QA-016\windows",$root,$directory){Test-SocPrivateLocation $item}
$guestLog=@(Get-Content -LiteralPath (Join-Path $root 'guest-tests.jsonl') -Encoding utf8|ForEach-Object {$_|ConvertFrom-Json}|Where-Object {$_.vm -eq $VM -and $_.rc -eq 0 -and $_.authorized})
foreach($check in "secure","enroll","verify","retire"){
 if(!($guestLog|Where-Object {$_.mode -eq $check -and $_.commands -ge 1 -and @($_.guestResults|Where-Object {$_ -ne 0}).Count -eq 0})){throw "No proof $check"}
}
$all=@(Get-ChildItem -LiteralPath $directory -Force)
if(($all.Count -ne $ticket.files) -or @($all|Where-Object {$_.PSIsContainer -or $_.DirectoryName -cne $directory -or $_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count -gt 0){ throw "Package content"}
foreach($item in $all){Test-SocPrivateLocation $item.FullName}
$lines=Get-Content -LiteralPath (Join-Path $directory 'SHA256SUMS') -Encoding ascii
$valid=@('SHA256SUMS','Порядок установки.txt','client.keys')
foreach($line in $lines){
 if($line -cnotmatch '^([0-9a-f]{64})  ([a-zA-Z0-9][A-Za-z0-9_.-]+)$'){throw "Manifest format"}
 $digest=$Matches[1]; $file=$Matches[2]
 if($valid -contains $file -or $all.Name -cnotcontains $file -or (Get-FileHash -LiteralPath (Join-Path $directory $file) -Algorithm SHA256).Hash -ne $digest){throw "Manifest mismatch"}
 $valid+=$file
}
if($valid.Count -ne $all.Count -or @(Compare-Object -ReferenceObject $valid -DifferenceObject $all.Name).Count -ne 0){throw "File set mismatch"}
$fields=([IO.File]::ReadAllText((Join-Path $directory 'client.keys'))).Trim().Split(' ')
if($fields.Count -ne 4 -or $fields[0] -cne $ticket.agent -or $fields[1] -cnotmatch $(if($VM -eq 'xp'){'^socxp-[a-f0-9]{12}-SOC-XP-QA$'}else{'^'+[Regex]::Escape($known[$VM])+'$'}) -or $fields[2] -cne 'any'){throw 'Not a matching laboratory identity'}
$fields=$null
foreach($item in $all){Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop}
if(@(Get-ChildItem -LiteralPath $directory -Force).Count -ne 0){throw "Unexpected data"}
[IO.Directory]::Delete($directory,$false)
if(Test-Path -LiteralPath $directory){throw "Cleanup"}
$receipt=[ordered]@{at=[DateTime]::UtcNow.ToString("o");asset=$ticket.asset;agent=$ticket.agent;files=$all.Count;checked=$lines.Count;verified=$true;private_acl=$true;host_retired=$true;guest_staging_retired=$true}
[IO.File]::WriteAllText($result,($receipt|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
Write-Output "Retired private installation media $VM, verified $($lines.Count) hashes"
