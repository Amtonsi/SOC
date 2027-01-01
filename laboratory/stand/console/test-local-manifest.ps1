# Автономная проверка локального набора SOC 0.1.5. Доступ к ВМ и сети не требуется.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Assert-SocLocalFile {
    param([string]$Path,[string]$Sha256)
    $item=Get-Item -LiteralPath $Path -Force
    if ($item.PSProvider.Name -ne 'FileSystem' -or $item.PSIsContainer -or $item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Требуется обычный локальный файл $Path"
    }
    $inputFile=[IO.File]::OpenRead($item.FullName)
    try {
        $alg=[Security.Cryptography.SHA256]::Create()
        try {$digest=[BitConverter]::ToString($alg.ComputeHash($inputFile)).Replace('-','')} finally {$alg.Dispose()}
    } finally {$inputFile.Dispose()}
    if ($digest -ne $Sha256) {throw "Не совпадает SHA-256 файла $Path"}
}
function Assert-SocLocalDirectory {
    param([string]$Path)
    $dir=Get-Item -LiteralPath $Path -Force
    if ($dir.PSProvider.Name -ne 'FileSystem' -or !$dir.PSIsContainer -or $dir.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Требуется обычный локальный каталог $Path"
    }
}
function Test-SocLocalTree {
    param([string]$Folder,[string]$Prefix,[System.Collections.Generic.Dictionary[string,string]]$Expected)
    Assert-SocLocalDirectory $Folder
    foreach($entry in Get-ChildItem -LiteralPath $Folder -Force){
        if($entry.Attributes -band [IO.FileAttributes]::ReparsePoint){throw "Неожиданная ссылка $($entry.FullName)"}
        $key=$Prefix+$entry.Name
        if($entry.PSIsContainer){
            $exact=$key+'/'
            if(!($Expected.Keys.Where({$_.StartsWith($exact,[StringComparison]::Ordinal)},'First').Count)){
                throw "Посторонний каталог $key"
            }
            Test-SocLocalTree $entry.FullName $exact $Expected
        }elseif($key -cne 'SHA256SUMS'){
            if(!$Expected.ContainsKey($key)){throw "Посторонний файл $key"}
            Assert-SocLocalFile $entry.FullName $Expected[$key]
            [void]$Expected.Remove($key)
        }
    }
}
function Test-SocLocalMedia {
    param([string]$Root,[string]$Digest,[int]$Count)
    Assert-SocLocalDirectory $Root
    $file=Join-Path $Root 'SHA256SUMS'
    Assert-SocLocalFile $file $Digest
    $expected=[System.Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    foreach($row in [IO.File]::ReadAllLines($file,[Text.Encoding]::ASCII)){
        if($row -cnotmatch '^([a-f0-9]{64})  ([\w.@+~-]+(?:/[\w.@+~-]+)*)$'){throw "Неизвестная строка в $file"}
        $key=$Matches[2]
        $value=$Matches[1]
        if($key -match '(^|/)\.{1,2}(/|$)' -or $expected.ContainsKey($key)){throw "Некорректное имя $key"}
        $expected.Add($key,$value)
    }
    if($expected.Count -ne $Count){throw "Изменилось число записей в $file"}
    Test-SocLocalTree $Root '' $expected
    if($expected.Count){throw "Отсутствуют файлы из $file"}
    Write-Output "Проверены все записи списка в $Root. Файлов — $Count."
}
$place=Join-Path $PSScriptRoot ('test-media-'+[guid]::NewGuid().ToString('N'))
$child=Join-Path $place 'records'
[void][IO.Directory]::CreateDirectory($child)
function Measure-SocFixtureFile([string]$Path){
    $alg=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($alg.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-','').ToLowerInvariant()} finally {$alg.Dispose()}
}
function Assert-SocRejected([string]$Case,[string]$Root,[string]$Digest,[int]$Total){
    $rejected=$false
    try{Test-SocLocalMedia $Root $Digest $Total}catch{$rejected=$true}
    if(!$rejected){throw "Invalid fixture accepted $Case"}
    Write-Output "REJECTED $Case"
}
$data=Join-Path $child 'event.json'
$m=Join-Path $place 'SHA256SUMS'
[IO.File]::WriteAllText($data,'{"n":1}')
$h=Measure-SocFixtureFile $data
[IO.File]::WriteAllText($m,($h+'  records/event.json'+[char]10))
$d=Measure-SocFixtureFile $m
Test-SocLocalMedia $place $d 1
[IO.File]::WriteAllText($data,'{"n":2}')
Assert-SocRejected 'modified byte' $place $d 1
[IO.File]::WriteAllText($data,'{"n":1}')
[IO.File]::WriteAllText((Join-Path $child 'extra.txt'),'extra')
Assert-SocRejected 'extra file' $place $d 1
[IO.File]::WriteAllText($m,($h+'  ../event.json'+[char]10))
Assert-SocRejected 'list digest' $place $d 1
Assert-SocRejected 'parent path' $place (Measure-SocFixtureFile $m) 1
[IO.File]::WriteAllText($m,(($h+'  records/event.json'+[char]10)*2))
Assert-SocRejected 'duplicate entry' $place (Measure-SocFixtureFile $m) 2
Write-Output 'MEDIA QA PASSED'