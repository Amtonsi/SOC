#requires -Version 5.1
<#
  One-shot fallback for machines already enrolled with another manager.
  No event text, arguments, user names or machine name are read into the output.
  The file must reside in a protected directory chosen by the local administrator.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Destination,
    [ValidateSet('Application','System','Security','Microsoft-Windows-TaskScheduler/Operational')]
    [string[]]$Channel = @('Application','System'),
    [ValidateRange(1,200)][int]$PerChannel=20
)
$ErrorActionPreference = 'Stop'
$path = [System.IO.Path]::GetFullPath($Destination)
$rows = [System.Collections.Generic.List[string]]::new()
foreach ($name in $Channel) {
    $events = @(Get-WinEvent -LogName $name -MaxEvents $PerChannel -ErrorAction Stop)
    foreach ($e in $events) {
        if ($null -eq $e.TimeCreated -or $null -eq $e.RecordId) {throw "Incomplete metadata in $name"}
        $stamp = $e.TimeCreated.ToUniversalTime().ToString('o')
        $row = [ordered]@{
            uid = "log/$name/$($e.RecordId)/$stamp"
            win = @{
                system = [ordered]@{
                    eventID = [int]$e.Id
                    channel = $name
                    systemTime = $stamp
                    eventRecordID = [string]$e.RecordId
                    providerName = [string]$e.ProviderName
                }
                eventdata = @{}
            }
            metadata_only = $true
        }
        $rows.Add(($row | ConvertTo-Json -Depth 5 -Compress))
    }
    Write-Output ("Read {0} {1}" -f $name,$events.Count)
}
$stream = [System.IO.File]::Open($path,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write,[System.IO.FileShare]::None)
try {
    $writer = [System.IO.StreamWriter]::new($stream,[System.Text.UTF8Encoding]::new($false))
    try {
        foreach ($row in $rows) {$writer.WriteLine($row)}
    } finally {$writer.Dispose()}
} finally {$stream.Dispose()}
Write-Output ("Created {0} metadata records" -f $rows.Count)
