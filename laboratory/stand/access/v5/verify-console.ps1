# Проверка дополнения SOC Console в Windows. Обновлять только после проверки внешней контрольной суммы.
[CmdletBinding()]
param([string]$Root = 'C:\Users\labuser\AppData\Local\SOC\Console-0.1.5')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$trusted = '85fd2a0131119e4c67667a863a0136ebc30f1ffb89c75cdaa0397d303ba0e1c6'
$archive = 'a3fec0d65e3bf05984442f44a09411ef0979f1c9caf01cb738bb7e0b583fcac0'
$media = '0699b5c348736c99c664f8b4971b21d249e3d36fae59a1632bbc8f1d42bab3f5'
$base = Get-Item -LiteralPath $Root -Force
if (!$base.PSIsContainer -or $base.PSProvider.Name -ne 'FileSystem' -or $base.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Выберите обычный локальный каталог поставки.'
}
$paths = [System.Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
function Add-SocManifest {
    param([string]$Prefix,[string]$Fingerprint)
    $file = Join-Path $base.FullName ($Prefix + 'SHA256SUMS')
    $item = Get-Item -LiteralPath $file -Force
    if ($item.PSIsContainer -or $item.Length -gt 4MB -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Некорректный файл $file"}
    $raw = [IO.File]::ReadAllBytes($item.FullName)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {$digest = [BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')} finally {$sha.Dispose()}
    if ($digest -ne $Fingerprint) {throw "Подлинность списка не подтверждена $file"}
    foreach ($line in [Text.Encoding]::ASCII.GetString($raw).Split([char]10)) {
        if ($line -eq '') {continue}
        if ($line -cnotmatch '^([0-9a-f]{64})  ([A-Za-z0-9_.@+/-]+)$') {throw 'Неизвестный формат строки контрольной суммы'}
        $name = $Prefix + $Matches[2]
        $expected = $Matches[1]
        if ($name -match '(^|/)(\.{1,2}|)(/|$)' -or $paths.ContainsKey($name)) {throw "Некорректное или повторное имя $name"}
        $paths.Add($name,$expected)
    }
}
function Test-SocTree {
    param([IO.DirectoryInfo]$Directory,[string]$Prefix)
    foreach ($entry in (Get-ChildItem -LiteralPath $Directory.FullName -Force)) {
        $name = $Prefix + $entry.Name
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Ссылка в комплекте $name"}
        if ($entry.PSIsContainer) {
            if (!$paths.Keys.Where({$_.StartsWith($name+'/',[StringComparison]::Ordinal)},'First').Count) {throw "Лишний каталог $name"}
            Test-SocTree $entry ($name + '/')
        } else {
            if ($name -ceq 'SHA256SUMS') {continue}
            if (!$paths.ContainsKey($name) -or !$seen.Add($name)) {throw "Неожиданный файл $name"}
            $stream = [IO.File]::OpenRead($entry.FullName)
            try {
                $fileHash = [Security.Cryptography.SHA256]::Create()
                try {$actual = [BitConverter]::ToString($fileHash.ComputeHash($stream)).Replace('-','')} finally {$fileHash.Dispose()}
            } finally {$stream.Dispose()}
            if ($actual -ne $paths[$name]) {throw "Не совпала контрольная сумма $name"}
        }
    }
}
try {
    Add-SocManifest '' $trusted
    if ($paths['CentOS-10-console.tar'] -ne $archive -or $paths['rpm-sha256.txt'] -ne $media -or $paths.Count -ne 25) {throw 'Не совпадают контрольные суммы клиента'}
    Write-Output "SOC Console 0.1.5   SHA-256   $archive"
    Write-Output "Проверка файлов в $($base.FullName)"
    Test-SocTree $base ''
    foreach ($name in $paths.Keys) {if (!$seen.Contains($name)) {throw "Нет обязательного файла $name"}}
    Write-Output "Проверка пройдена. Файлов по списку — $($seen.Count), включая архив 467 RPM."
    Write-Output "SHA-256 общего списка   $trusted"
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
