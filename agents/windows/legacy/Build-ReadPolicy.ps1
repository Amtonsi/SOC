# Build on a controlled Windows workstation with the Microsoft x86 tools.
[CmdletBinding()]
param(
    [string]$Tools = 'C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\14.50.35717',
    [string]$Kit = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$SDK = '10.0.26100.0',
    [string]$Destination = ''
)
$ErrorActionPreference = 'Stop'
if (!$Destination) { $Destination = $PSScriptRoot }
$bin = Join-Path $Tools 'bin\Hostx64\x86'
$obj = Join-Path $Destination 'ReadPolicy.obj'
$exe = Join-Path $Destination 'SOC-ReadPolicy.exe'
if (Test-Path -LiteralPath $obj) { throw 'Choose an empty build directory.' }
$inc = Join-Path $Kit "Include\$SDK"
$lib = Join-Path $Kit "Lib\$SDK\um\x86"
& "$bin\cl.exe" /nologo /c /TC /std:c17 /Zl /W3 /WX /O1 /GS /Brepro "/Fo$obj" "/I$Tools\include" "/I$inc\um" "/I$inc\shared" "/I$inc\ucrt" "$PSScriptRoot\ReadPolicy.c"
if ($LASTEXITCODE -ne 0) { throw 'C compilation failed.' }
& "$bin\link.exe" /NOLOGO /BREPRO /INCREMENTAL:NO /MACHINE:X86 /NODEFAULTLIB /SUBSYSTEM:CONSOLE,5.01 /SAFESEH /DYNAMICBASE /NXCOMPAT /ENTRY:entry /OPT:REF "/OUT:$exe" $obj "$lib\kernel32.lib" "$lib\NetAPI32.lib"
if ($LASTEXITCODE -ne 0) { throw 'Linker failed.' }
Remove-Item -LiteralPath $obj
$algorithm = [System.Security.Cryptography.SHA256]::Create()
try {
    [BitConverter]::ToString($algorithm.ComputeHash([IO.File]::ReadAllBytes($exe))).Replace('-', '').ToLowerInvariant()
} finally { $algorithm.Dispose() }
