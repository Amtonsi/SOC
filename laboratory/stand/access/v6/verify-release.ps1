# Проверка копии поставки SOC в Windows. Обновлять только после проверки внешней контрольной суммы.
[CmdletBinding()]
param([string]$Root = 'D:\SOC\releases\0.1.6')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$trusted = 'e9393e9ea62bb221f09fa3835ed7094aca37fe4bd2a668b8099000d77ef083e1'
$archive = 'a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3'
$media = '53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7'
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
    if ($paths['SOC-0.1.6.tar.gz'] -ne $archive -or $paths['offline/SHA256SUMS'] -ne $media) {throw 'Не совпадают контрольные суммы выпуска'}
    $external = Get-Item -LiteralPath (Join-Path $base.FullName 'offline') -Force
    if (!$external.PSIsContainer -or $external.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Некорректный каталог offline'}
    $before = $paths.Count
    Add-SocManifest 'offline/' $media
    if ($paths.Count - $before -ne 182) {throw 'Изменился список автономных файлов'}
    Write-Output "SOC 0.1.6   SHA-256   $archive"
    Write-Output "Проверка файлов в $($base.FullName)"
    Test-SocTree $base ''
    foreach ($name in $paths.Keys) {if (!$seen.Contains($name)) {throw "Нет обязательного файла $name"}}
    Write-Output "Проверка пройдена. Файлов по двум спискам — $($seen.Count), включая 182 файла автономного комплекта."
    Write-Output "SHA-256 общего списка   $trusted"
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
