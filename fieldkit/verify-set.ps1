# Контроль целостности эксплуатационного комплекта SOC 0.1.5 и закрытой копии.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$Digest,
    [Parameter(Mandatory=$true)][ValidateRange(1,10000)][int]$Count,
    [string]$Box,
    [string]$Python,
    [string]$SealedSha,
    [string]$SourceSha
)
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
function Assert-SocCopyAccess {
    param([string]$Path)
    $me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $system=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $folder=Split-Path -Path $Path
    Assert-SocLocalDirectory $folder
    foreach ($target in @($folder,$Path)) {
        $acl=Get-Acl -LiteralPath $target
        if (($target -eq $folder -and !$acl.AreAccessRulesProtected) -or
            $acl.GetOwner([System.Security.Principal.SecurityIdentifier]) -ne $me) {
            throw 'Проверьте владельца и наследование прав копии.'
        }
        foreach($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
            if($rule.IdentityReference -notin $me,$system -or $rule.AccessControlType -ne 'Allow'){
                throw 'Расширен доступ к закрытой копии.'
            }
        }
    }
}
try {
    Test-SocLocalMedia $Root $Digest $Count
    if ($Box -or $Python -or $SealedSha -or $SourceSha) {
        if (!$Box -or !$Python -or $SealedSha -cnotmatch '^[a-f0-9]{64}$' -or $SourceSha -cnotmatch '^[a-f0-9]{64}$') {
            throw 'Укажите путь к копии, интерпретатор и обе контрольные суммы.'
        }
        Assert-SocLocalFile $Box $SealedSha
        Assert-SocCopyAccess $Box
        $tool=Join-Path $Root 'fieldkit\safebox.py'
        $result=& $Python -I -B $tool check --box $Box --source-sha $SourceSha --sealed-sha $SealedSha
        if ($LASTEXITCODE -ne 0) {throw 'Не удалось проверить защищённый архив.'}
        $receipt=$result | ConvertFrom-Json
        if (!$receipt.verified -or $receipt.snapshot.version -ne '0.1.5' -or
            $receipt.source_sha256 -cne $SourceSha -or $receipt.sealed_sha256 -cne $SealedSha) {
            throw 'Неверный результат проверки копии.'
        }
        Write-Output "Владелец и права доступа проверены. Расшифрование и обе суммы SHA-256 подтверждены. Размер исходного архива в байтах $($receipt.source_bytes)."
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
