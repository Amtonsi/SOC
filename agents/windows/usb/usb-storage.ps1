#requires -Version 5.1
[CmdletBinding()]
param([switch]$Once)

$ErrorActionPreference = 'Stop'
$logDirectory = Join-Path $PSScriptRoot 'logs'
[void][IO.Directory]::CreateDirectory($logDirectory)
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Observation {
    param([string]$Action, $Device, [string]$Detail)

    $now = [DateTime]::UtcNow
    $entry = [ordered]@{
        source      = 'usb_storage_v1'
        action      = $Action
        observed_at = $now.ToString('o')
    }
    if ($null -ne $Device) {
        $entry.device_id = $Device.Id
        if ($Device.Serial) { $entry.serial = $Device.Serial }
        if ($Device.Drives) { $entry.drives = @($Device.Drives) }
        if ($Device.Model) { $entry.model = $Device.Model }
    }
    if ($Detail) { $entry.detail = $Detail }
    $day = $now.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $path = Join-Path $logDirectory "usb-storage-$day.jsonl"
    $json = ConvertTo-Json -InputObject @{ usb_storage = $entry } -Compress
    [IO.File]::AppendAllText($path, $json + [Environment]::NewLine, $utf8)
}

# Take two Storage-provider views around the CIM query. A disk number can be
# reused on a hot swap, so verify its device interface path as well.
function Get-UsbDiskPaths {
    $disks = @(Get-Disk -ErrorAction Stop)
    if ($disks.Count -eq 0) { throw 'Storage provider returned no disks.' }
    $paths = @{}
    foreach ($disk in $disks) {
        if ([string]::IsNullOrWhiteSpace($disk.BusType)) { throw 'A disk has no bus type.' }
        if ($disk.BusType -ne 'USB') { continue }
        if ($null -eq $disk.Number -or [string]::IsNullOrWhiteSpace($disk.Path)) {
            throw 'USB disk number or path is missing.'
        }
        $paths.Add([uint32]$disk.Number, [string]$disk.Path)
    }
    return $paths
}

function Get-UsbSnapshot {
    $before = Get-UsbDiskPaths
    $drives = @(Get-CimInstance -ClassName Win32_DiskDrive -Property Index, PNPDeviceID, Model, SerialNumber -ErrorAction Stop)
    if ($drives.Count -eq 0) { throw 'CIM returned no physical disks.' }
    $after = Get-UsbDiskPaths
    if ($before.Count -ne $after.Count) { throw 'USB disk list changed during query.' }

    $byNumber = @{}
    foreach ($drive in $drives) {
        if ($null -eq $drive.Index) { throw 'A CIM disk index is missing.' }
        $byNumber.Add([uint32]$drive.Index, $drive)
    }
    $snapshot = @{}
    foreach ($number in $before.Keys) {
        if ($before[$number] -ne $after[$number]) { throw 'USB disk path changed during query.' }
        $drive = $byNumber[$number]
        if ([string]::IsNullOrWhiteSpace($drive.PNPDeviceID)) {
            throw "CIM has no PnP instance ID for USB disk $number."
        }
        $id = [string]$drive.PNPDeviceID
        $letters = @()
        try {
            $letters = @(Get-Partition -DiskNumber $number -ErrorAction Stop | ForEach-Object {
                if ([string]$_.DriveLetter -match '^[a-zA-Z]$') { ([string]$_.DriveLetter).ToUpperInvariant() + ':' }
            })
        } catch {
            # Missing mount details do not establish a disconnection.
            $letters = @()
        }
        if ((Get-UsbDiskPaths)[$number] -ne $before[$number]) { throw 'USB disk changed during partition query.' }
        $snapshot.Add($id, [pscustomobject]@{ Id = $id; Model = $drive.Model
            Serial = ([string]$drive.SerialNumber).Trim(); Drives = $letters })
    }
    return $snapshot
}

$previous = $null
$inGap = $false
$lastGood = $null
$heartbeat = $null
do {
    try {
        $current = Get-UsbSnapshot
    } catch {
        if (-not $inGap) { Write-Observation 'collector_gap' $null $_.Exception.Message }
        if ($Once) { exit 1 }
        $inGap = $true
        Start-Sleep -Seconds 5
        continue
    }

    $observed = [DateTime]::UtcNow
    if (-not $inGap -and $null -ne $lastGood -and ([Math]::Abs(($observed - $lastGood).TotalSeconds) -gt 30)) {
        Write-Observation 'collector_gap' $null 'More than 30 seconds since the previous snapshot.'
        $inGap = $true
    }
    if ($inGap -or $null -eq $previous) {
        $action = 'present_on_start'
        $status = 'started'
        if ($inGap) {
            $action = 'present_after_gap'
            $status = 'recovered'
        }
        Write-Observation 'collector_ready' $null $status
        $heartbeat = $observed
        if ($null -eq $previous) { $initialUntil = $observed.AddSeconds(120) }
        elseif ($initialUntil -lt $observed.AddSeconds(30)) { $initialUntil = $observed.AddSeconds(30) }
        foreach ($device in $current.Values) { Write-Observation $action $device }
    } else {
        foreach ($id in $current.Keys) {
            if (-not $previous.ContainsKey($id)) {
                # Storage providers enumerate startup devices asynchronously.
                if ($observed -lt $initialUntil) { Write-Observation $action $current[$id] 'initial_enumeration' }
                else { Write-Observation 'connected' $current[$id] }
            }
            elseif (($previous[$id].Drives -join ',') -ne ($current[$id].Drives -join ',') -or
                    $previous[$id].Serial -ne $current[$id].Serial) {
                Write-Observation 'metadata' $current[$id]
            }
        }
        foreach ($id in $previous.Keys) {
            if (-not $current.ContainsKey($id)) { Write-Observation 'disconnected' $previous[$id] }
        }
    }
    if (($observed - $heartbeat).TotalSeconds -ge 300) {
        Write-Observation 'collector_heartbeat' $null 'observing'
        $heartbeat = $observed
    }
    $previous = $current
    $lastGood = $observed
    $inGap = $false
    if (-not $Once) { Start-Sleep -Seconds 5 }
} while (-not $Once)
