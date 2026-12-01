<#
.SYNOPSIS
  Verifies the user-mode (ETW) sensor end to end (elevated). Run from dist-usermode.

.DESCRIPTION
  1. Updates the installed service binary from .\bin if a newer build is there, and restarts it.
  2. Captures the ETW session state and ~60 s of telemetry (JSON Lines) with TgcClient. Anything
     the service spooled while no consumer was connected arrives first; the script waits until
     the stream is live before the self-test actions (progress is shown).
  3. While capturing, performs known, harmless self-test actions and records what they were:
       - starts a child process (cmd /c whoami)
       - writes, reads, renames and deletes a file in the output folder
       - creates, sets and deletes HKCU\Software\TgcSelfTest
       - opens a loopback TCP connection and sends/receives a few bytes
       - sends one loopback UDP datagram
       - looks up tgc-selftest-probe.invalid (a DNS packet with a known payload)
       - resolves www.msftconnecttest.com (DNS record attributed to this script)
       - runs a child PowerShell that only assigns a marker string (script block + AMSI records)
       - runs `netsh trace capture=yes` for ~12 s (non-persistent; its capture file is deleted),
         then a real-time NetEventPacketCapture session for ~12 s (removed afterwards), to find
         which documented route activates Windows' packet-capture filter
     then stops the consumer for 15 s and reconnects it, to check the spool replays the gap
  4. Copies collector.log. Everything goes to .\diag-<timestamp>\ for analysis.
  No settings are changed apart from restarting the TheGreatCollector service.

.PARAMETER Seconds
  Capture length (default 60).
#>
[CmdletBinding()]
param([int] $Seconds = 60)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script elevated.' }

$installDir = Join-Path $env:ProgramFiles 'TheGreatCollector'
$dataDir = Join-Path $env:ProgramData 'TheGreatCollector'
$out = Join-Path $PSScriptRoot ('diag-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $out | Out-Null
$marks = [ordered]@{ powershell_pid = $PID; started_utc = (Get-Date).ToUniversalTime().ToString('o') }
function Mark($k, $v) { $script:marks[$k] = $v; Write-Host "  $k = $v" }
function LogLines { @(Get-Content "$dataDir\collector.log" -ErrorAction SilentlyContinue).Count }
# A consumer first receives what was spooled while nobody was connected (the service keeps running
# between sessions, so this can be up to 2 GiB and take minutes), then the live stream. Self-test
# actions must happen once it is live, or the capture ends before they are reached.
function Wait-Live($proc, [int] $fromLine, [string] $capture, [int] $timeoutSec = 1800) {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $shown = 0
    while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
        if ($proc.HasExited) { throw "TgcClient exited early (see $out\client*-stderr.txt)" }
        $hit = Select-String -Path "$dataDir\collector.log" -SimpleMatch -Pattern "pipe client pid $($proc.Id) is now live" -ErrorAction SilentlyContinue |
               Where-Object LineNumber -gt $fromLine | Select-Object -First 1
        if ($hit) { Write-Host "  live after $([int]$sw.Elapsed.TotalSeconds) s: $($hit.Line)"; return }
        if ($sw.Elapsed.TotalSeconds - $shown -ge 15) {
            $shown = $sw.Elapsed.TotalSeconds
            $mb = if (Test-Path $capture) { [Math]::Round((Get-Item $capture).Length / 1MB) } else { 0 }
            Write-Host "  replaying the spooled backlog... $([int]$shown) s, $mb MB received"
        }
        Start-Sleep -Seconds 2
    }
    Write-Warning "backlog replay still running after $timeoutSec s; continuing anyway"
}

# ---- 1. update + restart ----
Write-Host '==> Restarting service (updating binary if a newer build is present)'
Stop-Service TheGreatCollector -Force -ErrorAction SilentlyContinue
$new = Join-Path $PSScriptRoot 'bin\TheGreatCollectorUM.exe'
if (Test-Path $new) { Copy-Item (Join-Path $PSScriptRoot 'bin\*.exe') $installDir -Force }
if (Test-Path "$dataDir\collector.log") { Copy-Item "$dataDir\collector.log" "$out\collector-before.log" }
$logStart = LogLines
Start-Service TheGreatCollector
Start-Sleep -Seconds 4
$backlog = Get-Content "$dataDir\collector.log" | Select-Object -Skip $logStart | Select-String 'bytes waiting from before this start' | Select-Object -First 1
if ($backlog) { Write-Host "  $($backlog.Line.Substring(20))  (replayed to the capture first)" -ForegroundColor Yellow }
logman query TheGreatCollector-Kernel -ets *> "$out\etw-session.txt"
logman query -ets *> "$out\etw-all-sessions.txt"

# ---- 2. capture ----
Write-Host "==> Capturing $Seconds s of telemetry"
$from = LogLines
$client = Start-Process "$installDir\TgcClient.exe" -PassThru -NoNewWindow `
    -RedirectStandardOutput "$out\telemetry.jsonl" -RedirectStandardError "$out\client-stderr.txt"
Wait-Live $client $from "$out\telemetry.jsonl"
Mark 'live_utc' (Get-Date).ToUniversalTime().ToString('o')
Start-Sleep -Seconds 6                                   # let rundown and the first batch flow

# ---- 3. self-test actions ----
Write-Host '==> Self-test actions'
$child = Start-Process cmd.exe -ArgumentList '/c whoami > NUL' -PassThru -WindowStyle Hidden -Wait
Mark 'child_pid' $child.Id

$f = Join-Path $out 'tgc-selftest.txt'
Set-Content -Path $f -Value 'TGC-SELFTEST-CONTENT' -Encoding ascii
Mark 'file_read_back' (([string](Get-Content -Raw $f)).Trim())
Start-Sleep -Seconds 3      # content is read back about 1 s after the close: keep the file that long
Rename-Item $f 'tgc-selftest-renamed.txt'
Remove-Item (Join-Path $out 'tgc-selftest-renamed.txt')
Mark 'file_path' $f

New-Item -Path 'HKCU:\Software\TgcSelfTest' -Force | Out-Null
Set-ItemProperty -Path 'HKCU:\Software\TgcSelfTest' -Name 'Marker' -Value 'TGC-SELFTEST'
Set-ItemProperty -Path 'HKCU:\Software\TgcSelfTest' -Name 'Number' -Value 305419896 -Type DWord
Start-Sleep -Seconds 3      # the sensor reads SetValue data back about 1 s later: keep the key that long
Remove-Item -Path 'HKCU:\Software\TgcSelfTest' -Recurse
Mark 'registry_key' 'HKCU\Software\TgcSelfTest'

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$tcp = [Net.Sockets.TcpClient]::new()
$tcp.Connect('127.0.0.1', $port)
$srv = $listener.AcceptTcpClient()
$bytes = [Text.Encoding]::ASCII.GetBytes('TGC-SELFTEST-PING')
$tcp.GetStream().Write($bytes, 0, $bytes.Length)
$buf = New-Object byte[] 64
[void]$srv.GetStream().Read($buf, 0, 64)
Mark 'tcp_client_port' $tcp.Client.LocalEndPoint.Port
$tcp.Close(); $srv.Close(); $listener.Stop()
Mark 'tcp_server_port' $port

$urx = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
$utx = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
$ubytes = [Text.Encoding]::ASCII.GetBytes('TGC-SELFTEST-UDP')
[void]$utx.Send($ubytes, $ubytes.Length, $urx.Client.LocalEndPoint)
$from = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
$urx.Client.ReceiveTimeout = 2000
[void]$urx.Receive([ref]$from)
Mark 'udp_receiver_port' $urx.Client.LocalEndPoint.Port
Mark 'udp_sender_port' $utx.Client.LocalEndPoint.Port
$urx.Close(); $utx.Close()

# DNS query for a name that cannot exist (.invalid is reserved): a recognisable payload for packet
# capture. It goes to this machine's configured DNS server, like any lookup.
Resolve-DnsName -Name 'tgc-selftest-probe.invalid' -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
Mark 'dns_probe' 'tgc-selftest-probe.invalid'

# Decoded-ETW checks. A lookup through the normal resolver API (DNS-Client 3008 is logged in the
# calling process, so the DNS record must carry this script's pid). The name is the one Windows'
# own connectivity check resolves routinely.
try { [void][Net.Dns]::GetHostAddresses('www.msftconnecttest.com') } catch { }
Mark 'dns_lookup' 'www.msftconnecttest.com'
# A child PowerShell that only assigns a string. The string names Win32 APIs PowerShell treats as
# suspicious, so the script block is logged (4104) even without a logging policy, and AMSI scans it
# (1101). Nothing is called or changed.
$ps = Start-Process powershell.exe -PassThru -Wait -WindowStyle Hidden `
    -ArgumentList '-NoProfile', '-NonInteractive', '-Command', '$null = ''TGC-SELFTEST-SCRIPT VirtualAlloc GetProcAddress'''
Mark 'script_pid' $ps.Id
Mark 'script_marker' 'TGC-SELFTEST-SCRIPT'

# Packet-capture experiment. The sensor enables the NDIS capture provider itself; if no frames
# arrive, the question is whether Windows only activates its capture filter the way `netsh trace`
# does. Run netsh trace (in-box, non-persistent, small circular file) for a few seconds: if the
# sensor's PacketFrames counter rises only during this window, that is the missing step.
Write-Host '==> Packet capture experiment 1: netsh trace capture for ~12 s (records its provider settings)'
$nt = Join-Path $out 'nettrace-probe.etl'
Mark 'netsh_probe_start_utc' (Get-Date).ToUniversalTime().ToString('o')
netsh trace start capture=yes report=disabled persistent=no maxsize=16 filemode=circular overwrite=yes tracefile="$nt" *> "$out\netsh-start.txt"
logman query -ets *> "$out\netsh-sessions.txt"                  # session list while netsh runs (its session name varies)
Start-Sleep -Seconds 3
Resolve-DnsName -Name 'tgc-selftest-probe2.invalid' -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
Start-Sleep -Seconds 9
netsh trace stop *> "$out\netsh-stop.txt"
Mark 'netsh_probe_end_utc' (Get-Date).ToUniversalTime().ToString('o')
# netsh's own capture file contains this machine's traffic: not needed, do not keep it
Remove-Item "$out\nettrace-probe*" -Force -ErrorAction SilentlyContinue

Start-Sleep -Seconds 12                                           # a quiet stats interval between experiments

Write-Host '==> Packet capture experiment 2: NetEventPacketCapture (documented API), real-time, ~12 s'
$ne = 'TgcProbeNetEvent'
Remove-NetEventSession -Name $ne -ErrorAction SilentlyContinue
Mark 'netevent_probe_start_utc' (Get-Date).ToUniversalTime().ToString('o')
try {
    New-NetEventSession -Name $ne -CaptureMode RealtimeLocal -ErrorAction Stop | Out-Null
    Add-NetEventPacketCaptureProvider -SessionName $ne -TruncationLength 512 -ErrorAction Stop | Out-Null
    Start-NetEventSession -Name $ne -ErrorAction Stop
    $nes = Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetEventSession -Filter "Name='$ne'"
    $nes | Format-List * | Out-String -Width 200 | Set-Content "$out\netevent-session.txt"
    # raw numeric values (Format-List shows enum names), in case the service ever creates this session itself
    $nes.CimInstanceProperties | ForEach-Object { "raw $($_.Name) = $($_.Value)" } | Add-Content "$out\netevent-session.txt"
    Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetEventPacketCaptureProvider | Where-Object SessionName -eq $ne |
        Format-List * | Out-String -Width 200 | Add-Content "$out\netevent-session.txt"
    logman query $ne -ets *>> "$out\netevent-session.txt"
    Start-Sleep -Seconds 3
    Resolve-DnsName -Name 'tgc-selftest-probe3.invalid' -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
    Start-Sleep -Seconds 9
} catch {
    "NetEvent experiment failed: $_" | Add-Content "$out\netevent-session.txt"
} finally {
    Stop-NetEventSession -Name $ne -ErrorAction SilentlyContinue
    Remove-NetEventSession -Name $ne -ErrorAction SilentlyContinue
    Mark 'netevent_probe_end_utc' (Get-Date).ToUniversalTime().ToString('o')
}
Mark 'selftest_done_utc' (Get-Date).ToUniversalTime().ToString('o')

# ---- 4. finish ----
$left = [Math]::Max(12, $Seconds - 6)                    # >= one SENSOR_STATS interval after the tests
Write-Host "==> Waiting $left s more"
Start-Sleep -Seconds $left
Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue

# Spool: with no consumer connected the service keeps producing (stats every 10 s, file activity...).
# Reconnect after a gap: what was produced meanwhile must be replayed first.
Write-Host '==> Spool test: 15 s with no consumer, then reconnect until live + 8 s'
Mark 'consumer_gap_start_utc' (Get-Date).ToUniversalTime().ToString('o')
Start-Sleep -Seconds 15
$from = LogLines
$client2 = Start-Process "$installDir\TgcClient.exe" -PassThru -NoNewWindow `
    -RedirectStandardOutput "$out\telemetry-after-gap.jsonl" -RedirectStandardError "$out\client2-stderr.txt"
Wait-Live $client2 $from "$out\telemetry-after-gap.jsonl"
Start-Sleep -Seconds 8
Stop-Process -Id $client2.Id -Force -ErrorAction SilentlyContinue
Mark 'consumer_gap_end_utc' (Get-Date).ToUniversalTime().ToString('o')
Start-Sleep -Milliseconds 500

Get-NetAdapter -ErrorAction SilentlyContinue | Format-Table -AutoSize Name, InterfaceDescription, Status, MediaType, ifIndex | Out-String -Width 200 | Set-Content "$out\adapters.txt"
Get-NetAdapterBinding -ComponentID ms_ndiscap -ErrorAction SilentlyContinue | Format-Table -AutoSize Name, Enabled | Out-String | Add-Content "$out\adapters.txt"
Get-Service ndiscap, pktmon -ErrorAction SilentlyContinue | Format-Table -AutoSize Name, Status | Out-String | Add-Content "$out\adapters.txt"
Copy-Item "$dataDir\collector.log" "$out\collector.log" -ErrorAction SilentlyContinue
$marks | ConvertTo-Json | Set-Content "$out\selftest.json" -Encoding utf8
Get-Service TheGreatCollector | Format-Table -AutoSize Name, Status | Out-String | Set-Content "$out\service.txt"

$mb = if (Test-Path "$out\telemetry.jsonl") { [Math]::Round((Get-Item "$out\telemetry.jsonl").Length / 1MB) } else { 0 }
Write-Host "`nDone: $mb MB of telemetry in $out" -ForegroundColor Green
Write-Host 'The telemetry contains command lines, file paths and network endpoints from this machine.'
