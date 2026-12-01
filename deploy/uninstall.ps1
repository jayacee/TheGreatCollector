<#
.SYNOPSIS
  Removes TheGreatCollector from a test machine (elevated). Run from the dist folder.
.PARAMETER RemoveData
  Also delete %ProgramData%\TheGreatCollector (log, pipe_identity.pub).
.NOTES
  The pipe identity key stays in the machine key store (CNG key
  "TheGreatCollector-PipeIdentity-v1") so a reinstall keeps the same pinned identity.
.PARAMETER UntrustTestCert
  Remove driver\TgcTest.cer from LocalMachine Root and TrustedPublisher.
#>
[CmdletBinding()]
param([switch] $RemoveData, [switch] $UntrustTestCert)
$ErrorActionPreference = 'Continue'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script elevated.' }

if (Get-Service TheGreatCollector -ErrorAction SilentlyContinue) {
    Stop-Service TheGreatCollector -Force -ErrorAction SilentlyContinue
    sc.exe delete TheGreatCollector | Out-Null
    Write-Host 'Service removed.'
}

if ((fltmc filters | Select-String -SimpleMatch 'TgcDriver') -ne $null) {
    fltmc unload TgcDriver
    Write-Host 'Driver unloaded.'
}
$inf = Join-Path $PSScriptRoot 'driver\TgcDriver.inf'
if (Test-Path $inf) {
    Start-Process rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultUninstall.NTamd64 132 $inf" -Wait
}
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\TgcDriver') { sc.exe delete TgcDriver | Out-Null }
Remove-Item "$env:SystemRoot\System32\drivers\TgcDriver.sys" -ErrorAction SilentlyContinue
Write-Host 'Driver removed (a reboot may be needed if it could not be unloaded).'

Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'TheGreatCollector') -ErrorAction SilentlyContinue
if ($RemoveData) { Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'TheGreatCollector') -ErrorAction SilentlyContinue }
$cer = Join-Path $PSScriptRoot 'driver\TgcTest.cer'
if ($UntrustTestCert -and (Test-Path $cer)) {
    $tp = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cer).Thumbprint
    Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $tp | Remove-Item
    Write-Host "Test certificate $tp removed from LocalMachine Root and TrustedPublisher."
}
Write-Host 'Done.'
