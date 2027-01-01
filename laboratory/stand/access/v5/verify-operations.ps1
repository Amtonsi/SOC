[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
try {
    $env:PSModulePath=Join-Path $PSHOME 'Modules'
    $root=Join-Path (Split-Path -Parent $PSScriptRoot) 'operations-0.1.5'
    $file=Join-Path $root 'fieldkit\verify-set.ps1'
    foreach($path in @($root,(Join-Path $root 'fieldkit'),$file)){
        if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){
            throw 'Проверка ссылок не пройдена.'
        }
    }
    if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne 'bd9112e667a37a65e718bca5afdbe3d2e48b9c4844390ca7492b8aa7602457d0'){
        throw 'Изменилась проверочная программа.'
    }
    $box=Join-Path (Split-Path -Parent $PSScriptRoot) 'backup-0.1.5\soc-20261229T024002Z-5119c6.socbox'
    $py=Join-Path $env:LOCALAPPDATA 'SOC\Operations-015\Scripts\python.exe'
    & $file -Root $root -Digest '6332837ee99a006d553bf622cd2a8fd1600f8a3235386342383169d8de698187' -Count 115 -Box $box -Python $py -SourceSha 'a896a089fef8f1111bd41afebcc989206776b73ffc8682aaabbfa3ca145f0d4e' -SealedSha 'f2f9f03390c28245d93a07c3e3c38f78bca7dcba320ff9a323e5c5b461a8ac8c'
    if ($LASTEXITCODE) {throw 'Контрольный запуск завершился с ошибкой.'}
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
exit 0
