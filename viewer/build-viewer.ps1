<#
.SYNOPSIS
  Builds TgcViewer.exe. Uses the .NET SDK (TgcViewer.csproj) when one is installed; otherwise
  Visual Studio's Roslyn compiler against the .NET Framework 4.8 assemblies in Windows.
.PARAMETER OutDir
  Output folder (default: .\bin next to this script).
.PARAMETER NoSdk
  Force the Roslyn (no SDK) path.
#>
[CmdletBinding()]
param([string] $OutDir, [switch] $NoSdk)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 does not set $PSScriptRoot while binding param() defaults.
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'bin' }

$haveSdk = $false
if (-not $NoSdk -and (Get-Command dotnet -ErrorAction SilentlyContinue)) { $haveSdk = [bool](& dotnet --list-sdks 2>$null) }
if ($haveSdk) {
    & dotnet build (Join-Path $PSScriptRoot 'TgcViewer.csproj') -c Release -o $OutDir -nologo -v:minimal
    if ($LASTEXITCODE -ne 0) { throw "dotnet build failed ($LASTEXITCODE)" }
    Write-Host "Built $(Join-Path $OutDir 'TgcViewer.exe') (.NET SDK)"
    return
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$csc = $null
if (Test-Path $vswhere) { $csc = & $vswhere -latest -products * -find 'MSBuild\**\Bin\Roslyn\csc.exe' | Select-Object -First 1 }
if (-not $csc) { throw 'Roslyn csc.exe not found (install Visual Studio Build Tools), or build TgcViewer.csproj with the .NET SDK.' }

$fx = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$refs = 'mscorlib.dll', 'System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll' |
        ForEach-Object { '/reference:' + (Join-Path $fx $_) }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$out = Join-Path $OutDir 'TgcViewer.exe'
$src = Get-ChildItem $PSScriptRoot -Filter *.cs | ForEach-Object FullName

& $csc /nologo /noconfig /nostdlib+ /target:winexe /platform:anycpu /optimize+ /langversion:latest `
    /warn:4 /warnaserror+ /nowarn:1701,1702 `
    "/win32manifest:$(Join-Path $PSScriptRoot 'app.manifest')" "/out:$out" @refs @src
if ($LASTEXITCODE -ne 0) { throw "csc failed ($LASTEXITCODE)" }
Write-Host "Built $out"
