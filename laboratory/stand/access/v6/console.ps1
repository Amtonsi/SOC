param([switch]$Check)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramFiles 'VMware\VMware Workstation'
$gui = Join-Path $dir 'vmware.exe'
$vmrun = Join-Path $dir 'vmrun.exe'
$guest = Join-Path $env:LOCALAPPDATA 'SOC\VM\SOC-Console-0.1.5\soc.vmx'
foreach ($file in @($gui,$vmrun,$guest)) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Не найден файл $file" }
    if ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Неожиданная ссылка на файл.' }
}
if (!(Select-String -LiteralPath $guest -Pattern '^displayName\s*=\s*"SOC Console"\s*$' -Quiet) -or
    !(Select-String -LiteralPath $guest -Pattern '^ethernet0\.connectionType\s*=\s*"hostonly"\s*$' -Quiet)) {
    throw 'Уточните параметры ВМ SOC Console перед запуском.'
}
$running = @(& $vmrun -T ws list)
if ($LASTEXITCODE -ne 0) { throw 'Не удалось проверить состояния ВМ.' }
if ($running -match '\\(?:browserqa|browser)\\soc\.vmx$') { throw 'Выключите временную ВМ browserqa. У неё тот же адрес.' }
if ($Check) {
    Write-Output ("SOC Console launcher verified. Running = " + ($running -contains $guest))
    exit 0
}
if ($running -contains $guest) {
    Start-Process -FilePath $gui -ArgumentList ('"'+$guest+'"')
} else {
    Start-Process -FilePath $gui -ArgumentList ('-x "'+$guest+'"')
}
