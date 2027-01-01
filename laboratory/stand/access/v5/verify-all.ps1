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
try {
    $root='D:\SOC'
    Assert-SocLocalDirectory $root
    Assert-SocLocalDirectory $PSScriptRoot
    Assert-SocLocalDirectory (Join-Path $root 'git')
    Assert-SocLocalDirectory (Join-Path $root 'releases')
    Assert-SocLocalDirectory (Join-Path $env:LOCALAPPDATA 'SOC')
    $bundle=Join-Path $root 'git\SOC-0.1.5.bundle'
    $bundleSha='36debaafd8d70f0cec4409a843ea1d791a5a5c15e99f62a082c51c89a5cad1b0'
    Assert-SocLocalFile $bundle $bundleSha
    $companion=Get-Item -LiteralPath ($bundle+'.sha256') -Force
    if($companion.PSIsContainer -or $companion.Attributes -band [IO.FileAttributes]::ReparsePoint -or
       $companion.Length -gt 128 -or [IO.File]::ReadAllText($companion.FullName).TrimEnd() -cne ($bundleSha+'  SOC-0.1.5.bundle')){
        throw 'Несовпадение списка для Git'
    }
    Write-Output 'Сверены архив истории Git и контрольная сумма.'
    Test-SocLocalMedia (Join-Path $root 'VMware-0.1.5') '345aa62e6ddbb1d46c5794991821d43f554a07725d2ef35b731a3623b033e88e' 9
    Test-SocLocalMedia (Join-Path $root 'checks-0.1.5') 'ef2f7364a25beaeeb5abcfa3cac8ac0c7194a5f3eda29177c303201313cfb0a8' 21
    $engine=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $checks=[ordered]@{
        'verify-console.ps1'='ef85fb2cfcabd40ba480839d6e6f8f701f6309582f43db4952ac6f4058883f0a'
        'verify-release.ps1'='1333dc718e6a79b1f5501a8613318a33a9385f4074706bc299dbf728f793111f'
    }
    foreach ($name in $checks.Keys) {
        $scriptPath=Join-Path $PSScriptRoot $name
        Assert-SocLocalFile $scriptPath $checks[$name]
        & $engine -NoProfile -File $scriptPath
        if($LASTEXITCODE -ne 0){throw "Ошибка проверки $name"}
    }
    Write-Output 'Проверены пять комплектов SOC 0.1.5. Расхождений нет.'
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
