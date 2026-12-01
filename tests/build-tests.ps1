<#
.SYNOPSIS
  Builds and runs the offline self-tests (no elevation, no service needed):
    phase2_selftest.exe       spool, file content, packet parser
    etw_decode_selftest.exe   ETW decoders (handle access, PowerShell, AMSI, DNS, tasks) and aggregation
#>
[CmdletBinding()]
param([string] $WorkDir = (Join-Path $env:TEMP ("tgc-selftest-" + [guid]::NewGuid().ToString('N'))))
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vcvars = & $vswhere -latest -products * -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'vcvars64.bat not found' }
$out = Join-Path $root 'build\tests'
New-Item -ItemType Directory -Force $out | Out-Null
$flags = '/nologo /std:c++20 /EHsc /W4 /WX /O2 /DUNICODE /D_UNICODE /DNOMINMAX'
$libs = 'bcrypt.lib crypt32.lib advapi32.lib ole32.lib tdh.lib ws2_32.lib'
$suites = @(
    @{ Exe = 'phase2_selftest.exe'; Src = 'tests\phase2_selftest.cpp', 'service\content.cpp', 'service\spool.cpp', 'service\packet_capture.cpp'; Arg = $WorkDir },
    @{ Exe = 'etw_decode_selftest.exe'; Src = 'tests\etw_decode_selftest.cpp', 'service\etw_collector.cpp', 'service\etw_decoder.cpp'; Arg = $null }
)
$code = 0
foreach ($s in $suites) {
    $srcs = $s.Src | ForEach-Object { "`"$(Join-Path $root $_)`"" }
    $obj = Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($s.Exe))
    New-Item -ItemType Directory -Force $obj | Out-Null
    cmd /c "`"$vcvars`" >nul && cl $flags $($srcs -join ' ') /Fo`"$obj\\`" /Fe`"$out\$($s.Exe)`" /link $libs"
    if ($LASTEXITCODE -ne 0) { throw "build of $($s.Exe) failed ($LASTEXITCODE)" }
    Write-Host "==== $($s.Exe)"
    if ($s.Arg) { & "$out\$($s.Exe)" $s.Arg } else { & "$out\$($s.Exe)" }
    if ($LASTEXITCODE -ne 0) { $code = 1 }
}
Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
exit $code
