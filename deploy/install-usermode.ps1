<#
.SYNOPSIS
  Installs the USER-MODE (driverless) TheGreatCollector build (elevated). Run from dist-usermode.

.DESCRIPTION
  No kernel driver, test signing or reboot is needed. The service consumes kernel ETW instead
  (see BLUEPRINT-USERMODE.md). It refuses to install while the driver build's TgcDriver
  filter is loaded, because both sensors would report the same activity twice.
  Undo with uninstall.ps1 (it handles both builds).

.PARAMETER ReadersGroup
  Create the local group "TheGreatCollector Readers"; members may read the telemetry pipe.
.PARAMETER AutoStart
  Start the service automatically at boot (default: demand start, started once by this script).
#>
[CmdletBinding()]
param([switch] $ReadersGroup, [switch] $AutoStart)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$installDir = Join-Path $env:ProgramFiles 'TheGreatCollector'
$exe = 'TheGreatCollectorUM.exe'

# ---- preconditions (nothing is changed before these pass) ----
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script elevated.' }
foreach ($f in "$here\bin\$exe", "$here\bin\TgcClient.exe") {
    if (-not (Test-Path $f)) { throw "Missing $f (run build.ps1 -UserMode)." }
}
if ((fltmc filters 2>$null | Select-String -SimpleMatch 'TgcDriver') -ne $null) {
    throw 'The kernel-driver build is installed (TgcDriver is loaded). Run uninstall.ps1 first.'
}

# ---- changes ----
if ($ReadersGroup -and -not (Get-LocalGroup -Name 'TheGreatCollector Readers' -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name 'TheGreatCollector Readers' -Description 'May read the TheGreatCollector telemetry pipe' | Out-Null
    Write-Host "Created local group 'TheGreatCollector Readers'."
}

$svc = Get-Service TheGreatCollector -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service TheGreatCollector -Force }
Write-Host "Copying binaries to $installDir"
New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item "$here\bin\$exe", "$here\bin\TgcClient.exe" $installDir -Force
if (Test-Path "$here\bin\TgcViewer.exe") { Copy-Item "$here\bin\TgcViewer.exe" $installDir -Force }

$svcStart = if ($AutoStart) { 'auto' } else { 'demand' }
$binPath = "`"$installDir\$exe`""
if (-not $svc) {
    sc.exe create TheGreatCollector binPath= $binPath start= $svcStart obj= LocalSystem DisplayName= "TheGreatCollector telemetry" | Out-Null
} else {
    # Switching from the driver build: point at the user-mode binary and drop the TgcDriver dependency.
    sc.exe config TheGreatCollector binPath= $binPath start= $svcStart depend= / | Out-Null
}
sc.exe description TheGreatCollector 'Collects endpoint telemetry from kernel ETW (no driver) and serves it on \\.\pipe\TheGreatCollector' | Out-Null
sc.exe failure TheGreatCollector reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
Start-Service TheGreatCollector
Start-Sleep -Seconds 3

Write-Host "`n--- status ---"
Get-Service TheGreatCollector | Format-Table -AutoSize Name, Status, StartType
logman query TheGreatCollector-Kernel -ets | Select-String 'Status|Name'
Write-Host "Log:     $env:ProgramData\TheGreatCollector\collector.log"
Write-Host "Consume: & '$installDir\TgcClient.exe' --stats      (or without --stats for JSON Lines)"
Write-Host "View:    & '$installDir\TgcViewer.exe' --live        (elevated; or open any .jsonl capture)"
