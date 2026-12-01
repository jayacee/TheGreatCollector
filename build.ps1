<#
.SYNOPSIS
  Builds every TheGreatCollector component and stages a deployable package in .\dist

.DESCRIPTION
  dist\
    bin\TheGreatCollector.exe   collector service (LocalSystem)
    bin\TgcClient.exe           reference consumer (JSON Lines)
    driver\TgcDriver.sys/.pdb   kernel sensor
    driver\TgcDriver.inf/.cat   install package (catalog regenerated after signing)
    install.ps1 / uninstall.ps1 / sign-test.ps1
    BLUEPRINT.md

  The driver is built with driver\build.cmd (direct cl/link) because WDK 10.0.26100
  has no MSBuild tasks for VS 2026. Binaries are UNSIGNED; run dist\sign-test.ps1 to
  test-sign them for a test-signing VM.

  -UserMode builds the driverless sensor instead (docs\BLUEPRINT-USERMODE.md) into .\dist-usermode:
    bin\TheGreatCollectorUM.exe, bin\TgcClient.exe, bin\TgcViewer.exe, install-usermode.ps1, uninstall.ps1,
    BLUEPRINT-USERMODE.md. No WDK, signing or test-signing machine is needed.

.PARAMETER PlatformToolset
  Overrides the projects' MSVC toolset (v145, Visual Studio 2026), e.g. v143 for Visual Studio 2022.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\build.ps1 [-Configuration Release|Debug] [-UserMode] [-PlatformToolset v143]
#>
[CmdletBinding()]
param(
    [ValidateSet('Release', 'Debug')] [string] $Configuration = 'Release',
    [switch] $UserMode,
    [string] $PlatformToolset
)
$toolsetArgs = @(if ($PlatformToolset) { "/p:PlatformToolset=$PlatformToolset" })
$ErrorActionPreference = 'Stop'
$root  = $PSScriptRoot
$dist  = Join-Path $root 'dist'
$obj   = Join-Path $root 'build'
$kits  = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
$sdkV  = '10.0.26100.0'

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# ---- toolchain ----------------------------------------------------------------------
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found: install Visual Studio with C++' }
$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\amd64\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw 'MSBuild not found' }

# ---- user-mode (driverless) package ---------------------------------------------------
if ($UserMode) {
    $dist = Join-Path $root 'dist-usermode'
    Step "Cleaning $dist"
    # Empty it rather than delete it (a shell is often sitting in this folder) and keep
    # diag-* captures from diagnose-usermode.ps1.
    New-Item -ItemType Directory -Force "$dist\bin" | Out-Null
    Get-ChildItem $dist -Exclude 'diag-*', 'bin' | Remove-Item -Recurse -Force
    Get-ChildItem "$dist\bin" | Remove-Item -Recurse -Force
    foreach ($p in @(@{ Name = 'service-um'; Proj = 'TheGreatCollectorUM.vcxproj' },
                     @{ Name = 'client';     Proj = 'client\TgcClient.vcxproj' })) {
        Step "Building $($p.Name) ($Configuration x64)"
        & $msbuild (Join-Path $root $p.Proj) /nologo /v:minimal /m `
            "/p:Configuration=$Configuration" /p:Platform=x64 @toolsetArgs `
            "/p:OutDir=$dist\bin\" "/p:IntDir=$obj\$($p.Name)\$Configuration\"
        if ($LASTEXITCODE -ne 0) { throw "$($p.Name) build failed" }
    }
    Step 'Building viewer (TgcViewer.exe, .NET Framework 4.8 WinForms)'
    & (Join-Path $root 'viewer\build-viewer.ps1') -OutDir "$dist\bin"
    Copy-Item "$root\deploy\install-usermode.ps1", "$root\deploy\diagnose-usermode.ps1", "$root\deploy\uninstall.ps1", "$root\docs\BLUEPRINT-USERMODE.md", "$root\docs\FEATURE-ASSESSMENT.md" $dist
    Step 'Package contents'
    Get-ChildItem -Recurse -File $dist | ForEach-Object { '{0,-30} {1,10:N0}' -f $_.FullName.Substring($dist.Length + 1), $_.Length }
    Write-Host "`nUser-mode build in $dist. Install (elevated) with dist-usermode\install-usermode.ps1." -ForegroundColor Yellow
    return
}

$inf2cat = Join-Path $kits "bin\$sdkV\x86\Inf2Cat.exe"
if (-not (Test-Path (Join-Path $kits "Include\$sdkV\km\fltKernel.h"))) { throw "WDK $sdkV kernel headers not found" }

# ---- clean staging ------------------------------------------------------------------
Step "Cleaning $dist"
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Force "$dist\bin", "$dist\driver" | Out-Null

# ---- user mode ----------------------------------------------------------------------
foreach ($p in @(@{ Name = 'service'; Proj = 'TheGreatCollector.vcxproj' },
                 @{ Name = 'client';  Proj = 'client\TgcClient.vcxproj' })) {
    Step "Building $($p.Name) ($Configuration x64)"
    & $msbuild (Join-Path $root $p.Proj) /nologo /v:minimal /m `
        "/p:Configuration=$Configuration" /p:Platform=x64 @toolsetArgs `
        "/p:OutDir=$dist\bin\" "/p:IntDir=$obj\$($p.Name)\$Configuration\"
    if ($LASTEXITCODE -ne 0) { throw "$($p.Name) build failed" }
}

# ---- kernel driver ------------------------------------------------------------------
Step "Building kernel driver ($Configuration)"
& cmd.exe /c "`"$root\driver\build.cmd`" $($Configuration.ToLower())"
if ($LASTEXITCODE -ne 0) { throw 'driver build failed' }
$drvOut = Join-Path $root "driver\bin\$($Configuration.ToLower())"
Copy-Item "$drvOut\TgcDriver.sys", "$drvOut\TgcDriver.pdb", "$root\driver\TgcDriver.inf" "$dist\driver\"

Step 'Generating driver catalog'
$cat = & $inf2cat "/driver:$dist\driver" /os:10_x64 2>&1
if ($LASTEXITCODE -ne 0 -or -not (Test-Path "$dist\driver\tgcdriver.cat")) { $cat; throw 'Inf2Cat failed' }

# ---- scripts + docs -----------------------------------------------------------------
Copy-Item "$root\deploy\*.ps1" $dist
Copy-Item "$root\docs\BLUEPRINT.md" $dist

# ---- summary ------------------------------------------------------------------------
Step 'Package contents'
Get-ChildItem -Recurse -File $dist | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 16)
    '{0,-28} {1,10:N0}  sha256:{2}...' -f $_.FullName.Substring($dist.Length + 1), $_.Length, $h
}
Write-Host "`nUNSIGNED build in $dist. Test-sign with dist\sign-test.ps1; install on a test VM with dist\install.ps1." -ForegroundColor Yellow
