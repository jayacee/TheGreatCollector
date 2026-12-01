<#
.SYNOPSIS
  Test-signs the staged package (run on the BUILD machine, from the dist folder).

.DESCRIPTION
  * Creates (or reuses) a self-signed code-signing certificate "CN=TheGreatCollector Test"
    in CurrentUser\My and exports its public part to driver\TgcTest.cer.
  * Signs TgcDriver.sys, TheGreatCollector.exe and TgcClient.exe (SHA-256).
  * Regenerates the catalog (it hashes the signed .sys) and signs it.
  Test signatures only load on machines with `bcdedit /set testsigning on` that trust
  TgcTest.cer (install.ps1 -TrustTestCert). Production requires an EV certificate and
  Microsoft attestation signing via Partner Center.
#>
[CmdletBinding()]
param([string] $Subject = 'CN=TheGreatCollector Test')
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0'
$signtool = Join-Path $kits 'x64\signtool.exe'
$inf2cat  = Join-Path $kits 'x86\Inf2Cat.exe'
foreach ($t in $signtool, $inf2cat) { if (-not (Test-Path $t)) { throw "missing $t (install the WDK/SDK)" } }

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -eq $Subject |
        Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    Write-Host "Creating self-signed test certificate $Subject"
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject -CertStoreLocation Cert:\CurrentUser\My `
                                      -HashAlgorithm SHA256 -KeyLength 3072 -NotAfter (Get-Date).AddYears(2)
}
Export-Certificate -Cert $cert -FilePath (Join-Path $here 'driver\TgcTest.cer') | Out-Null
Write-Host "Signing with $($cert.Subject) [$($cert.Thumbprint)]"

$files = @("$here\driver\TgcDriver.sys", "$here\bin\TheGreatCollector.exe", "$here\bin\TgcClient.exe")
& $signtool sign /fd sha256 /sha1 $cert.Thumbprint /s My $files
if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }

Remove-Item "$here\driver\tgcdriver.cat" -ErrorAction SilentlyContinue
& $inf2cat "/driver:$here\driver" /os:10_x64 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Inf2Cat failed' }
& $signtool sign /fd sha256 /sha1 $cert.Thumbprint /s My "$here\driver\tgcdriver.cat"
if ($LASTEXITCODE -ne 0) { throw 'catalog signing failed' }
Write-Host "Done. Copy the whole dist folder to the test VM and run install.ps1 -TrustTestCert (elevated)." -ForegroundColor Green
