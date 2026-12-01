<#
.SYNOPSIS
  Installs TheGreatCollector on a TEST machine (elevated). Run from the dist folder.

.DESCRIPTION
  Every precondition is checked BEFORE anything is changed on the machine:
    * elevation, package completeness
    * physical vs virtual machine (an unproven kernel driver belongs in a VM)
    * for a test-signed package: test signing ACTIVE in the running boot (not just set
      with bcdedit and still waiting for a reboot) and the test certificate trusted

  By default nothing starts automatically: the driver and service are demand-start and
  are started by this script only. If the driver crashes, a reboot gives you a clean
  machine. Use -BootStart once the sensor has survived Driver Verifier and a stress run.

.PARAMETER TrustTestCert
  Import driver\TgcTest.cer into LocalMachine Root + TrustedPublisher (test-signed builds).
.PARAMETER ReadersGroup
  Create the local group "TheGreatCollector Readers"; members may read the telemetry pipe.
.PARAMETER BootStart
  Driver = system start (loads early in boot), service = automatic.
.PARAMETER AllowPhysicalMachine
  Permit installation on physical hardware.
#>
[CmdletBinding()]
param([switch] $TrustTestCert, [switch] $ReadersGroup, [switch] $BootStart, [switch] $AllowPhysicalMachine)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$installDir = Join-Path $env:ProgramFiles 'TheGreatCollector'
$inf = Join-Path $here 'driver\TgcDriver.inf'
$sys = Join-Path $here 'driver\TgcDriver.sys'
$cer = Join-Path $here 'driver\TgcTest.cer'
$svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\TgcDriver'

# ===================================================================================
# Preconditions (no changes made yet)
# ===================================================================================
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script elevated.' }
foreach ($f in "$here\bin\TheGreatCollector.exe", "$here\bin\TgcClient.exe", $inf, $sys, "$here\driver\tgcdriver.cat") {
    if (-not (Test-Path $f)) { throw "missing $f - run from the dist folder produced by build.ps1" }
}

# --- virtual machine? (HypervisorPresent is useless here: it is true on any Hyper-V/VBS host) ---
$cs = Get-CimInstance Win32_ComputerSystem
$hw = "$($cs.Manufacturer) $($cs.Model) $((Get-CimInstance Win32_BIOS).Manufacturer)"
$isVm = $hw -match 'Virtual Machine|VMware|VirtualBox|innotek|QEMU|KVM|Xen|Parallels|Bochs|BHYVE|Standard PC'
if (-not $isVm -and -not $AllowPhysicalMachine) {
    throw @"
This looks like PHYSICAL hardware ($hw).
TgcDriver is an unproven kernel driver: a bug means a blue screen, and test signing lowers
the machine's protection against malicious drivers. Install it in a VM (Hyper-V/VMware/VirtualBox).
If you accept the risk on this machine, re-run with -AllowPhysicalMachine.
"@
}

# --- signing state ---
$sig = Get-AuthenticodeSignature $sys
if (-not $sig.SignerCertificate) { throw "TgcDriver.sys is unsigned. Run sign-test.ps1 on the build machine (or use a production-signed build)." }
$isTestSigned = Test-Path $cer
if ($isTestSigned) {
    $cerObj = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cer
    if ($sig.SignerCertificate.Thumbprint -ne $cerObj.Thumbprint) {
        throw "TgcDriver.sys is signed by $($sig.SignerCertificate.Subject) [$($sig.SignerCertificate.Thumbprint)] but TgcTest.cer is [$($cerObj.Thumbprint)]. Re-run sign-test.ps1."
    }
    # Active in THIS boot? The kernel's boot options are authoritative; bcdedit only shows the next boot.
    $active  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control').SystemStartOptions -match '\bTESTSIGNING\b'
    $pending = (bcdedit /enum '{current}' | Select-String -Pattern '^testsigning\s+Yes') -ne $null
    if (-not $active) {
        $secureBoot = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled -eq 1
        if ($pending)        { throw 'Test signing is set but NOT active yet: reboot, then run install.ps1 again.' }
        elseif ($secureBoot) { throw 'Test signing is off and Secure Boot is ON. Disable Secure Boot in the (VM) firmware settings, then: bcdedit /set testsigning on, reboot, re-run.' }
        else                 { throw 'Test signing is OFF. Run: bcdedit /set testsigning on   then reboot and re-run install.ps1.' }
    }
    $trusted = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher |
                 Where-Object Thumbprint -eq $cerObj.Thumbprint).Count -ge 2
    if (-not $trusted -and -not $TrustTestCert) {
        throw "The test certificate $($cerObj.Subject) is not trusted on this machine. Re-run with -TrustTestCert."
    }
}

# ===================================================================================
# Changes
# ===================================================================================
if ($isTestSigned -and $TrustTestCert) {
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
    Write-Host 'Test certificate trusted (LocalMachine Root + TrustedPublisher).'
}

if ($ReadersGroup -and -not (Get-LocalGroup -Name 'TheGreatCollector Readers' -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name 'TheGreatCollector Readers' -Description 'May read the TheGreatCollector telemetry pipe' | Out-Null
    Write-Host "Created local group 'TheGreatCollector Readers'."
}

# ---- files ----
Write-Host "Copying binaries to $installDir"
$svc = Get-Service TheGreatCollector -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service TheGreatCollector -Force }
New-Item -ItemType Directory -Force $installDir | Out-Null
Copy-Item "$here\bin\TheGreatCollector.exe", "$here\bin\TgcClient.exe" $installDir -Force

# ---- driver ----
if ((fltmc filters | Select-String -SimpleMatch 'TgcDriver') -ne $null) {
    Write-Host 'Unloading the previous driver instance'
    fltmc unload TgcDriver | Out-Null
}
Write-Host 'Installing kernel driver (INF DefaultInstall)'
$p = Start-Process -FilePath rundll32.exe -ArgumentList "setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 $inf" -Wait -PassThru
if (-not (Test-Path $svcKey)) { throw "driver service key not created (rundll32 exit $($p.ExitCode)); check C:\Windows\INF\setupapi.app.log" }

# Start type is enforced here as well, so re-installing over an old system-start registration is safe.
sc.exe config TgcDriver start= $(if ($BootStart) { 'system' } else { 'demand' }) | Out-Null

# The driver only accepts a client whose image path ends with this (volume-relative) path.
$allowed = (Join-Path $installDir 'TheGreatCollector.exe').Substring(2)   # strip "C:"
Set-ItemProperty "$svcKey\Parameters" -Name AllowedClientImage -Value $allowed

fltmc load TgcDriver
if ($LASTEXITCODE -ne 0) {
    $ci = Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 20 -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -match 'TgcDriver' } | Select-Object -First 1
    if ($ci) { Write-Warning "CodeIntegrity event $($ci.Id): $(($ci.Message -split "`n")[0])" }
    throw "fltmc load failed (0x{0:X8})." -f $LASTEXITCODE
}
Write-Host 'Driver loaded.'

# ---- service ----
$svcStart = if ($BootStart) { 'auto' } else { 'demand' }
if (-not (Get-Service TheGreatCollector -ErrorAction SilentlyContinue)) {
    sc.exe create TheGreatCollector binPath= "`"$installDir\TheGreatCollector.exe`"" start= $svcStart obj= LocalSystem depend= TgcDriver DisplayName= "TheGreatCollector telemetry" | Out-Null
    sc.exe description TheGreatCollector 'Collects endpoint telemetry from the TgcDriver kernel sensor and serves it on \\.\pipe\TheGreatCollector' | Out-Null
    sc.exe failure TheGreatCollector reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
} else {
    sc.exe config TheGreatCollector start= $svcStart | Out-Null
}
Start-Service TheGreatCollector
Start-Sleep -Seconds 3

Write-Host "`n--- status ---"
fltmc instances -f TgcDriver
sc.exe query TgcDriver | Select-String 'STATE'
Get-Service TheGreatCollector | Format-Table -AutoSize Name, Status, StartType
if (-not $BootStart) { Write-Host 'Demand-start: after a reboot start it again with  Start-Service TheGreatCollector  (loads the driver too).' }
Write-Host "Log:     $env:ProgramData\TheGreatCollector\collector.log"
Write-Host "Consume: & '$installDir\TgcClient.exe' --stats      (or without --stats for JSON Lines)"
