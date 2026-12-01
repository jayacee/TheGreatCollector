# Feature and data-point assessment

These recommendations are based on what live runs on the test machine (Windows 10 22H2, Wi-Fi laptop) actually produced,
captured with `deploy\diagnose-usermode.ps1`. The bug fixes made alongside this assessment are listed at the end.

**Sizes and value.** Cost: S = under a day, M = days, L = a week or more.

* **Baseline value:** how much the item helps a SIEM learn what normal looks like on an endpoint.
* **Detection value:** how directly the item exposes attacker behaviour.

---

## 1. What the data shows today

| Observation (from the captures) | Consequence |
|---|---|
| Registry reads are **98 %** of registry records, and registry is about **95 %** of volume during Windows servicing. That is 250–500 MB/min on a busy machine | Volume, not coverage, is the main practical risk to the SIEM pipeline |
| **1,508** raw `etw` records per minute are forwarded undecoded. 95 % are WMI-Activity; the rest are Kernel-Audit-API-Calls, PowerShell, .NET, AMSI and DNS-Client | High-value events (OpenProcess on lsass, PowerShell script blocks, AMSI buffers) are present but unreadable without decoding, while low-value WMI chatter dominates |
| Every DNS packet is attributed to **pid 2592** (the DNS Client service), never to the application that asked | The SIEM cannot tell which process looked up a domain, which is a core detection need |
| **10 %** of captured payload packets have no owning process | These are mostly flows that started before the sensor or broadcast traffic, but some are real gaps |
| **4 of 19** process starts have no integrity level or logon id | The process exited within about 1 s, before the service could open it |
| **0** named-pipe opens in 2,700 file records | Either the sample had none, or opens on the named-pipe file system are not reaching the sensor. **Needs checking**: named pipes are a classic C2 and lateral-movement channel |
| **159** "unbacked executable memory" alerts from snapshots | Probably mostly JIT code (browsers, .NET). Without triage this teaches the SIEM that injected-code alerts are normal |
| Spool grows 60–80 MB/min with no consumer | Hits the 2 GiB cap after about 30 minutes |
| Viewer loads about 30,000 lines/s (85 s for a 1.1 GB capture), holding 638 bytes per record | Fine for daily use; slow for multi-GB captures |

---

## 2. Sensor: data points to collect

Ranked by (baseline + detection value) / cost.

| # | Data point | Why it matters | How (user mode) | Cost |
|---|---|---|---|---|
| 1 | **Decode the forwarded ETW events into structured records** | Turns unreadable `etw` blobs into fields the SIEM can use. Examples: OpenProcess/OpenThread on another process with its access mask (credential theft, injection preparation), PowerShell script-block text (4104), AMSI-scanned content, scheduled-task registration, LDAP queries. The core value is an `OpenProcess(lsass, VM_READ)` record | TDH decoder already exists (`etw_decoder.cpp`). Map the Kernel-Audit-API-Calls events to `HANDLE_OP`. Add `SCRIPT` (PowerShell/AMSI) and `TASK` records | M |
| 2 | **DNS query → requesting process** | Names the app that resolved each domain, and gives every remote IP a hostname for both baseline and detection. Today all DNS appears to come from the DNS Client service | DNS-Client events 3006/3008 are logged in the *calling* process. Enable the keyword set that emits them (only 2 arrived in the sample) and decode query name, type, status and answers. A small DNS cache also lets network records carry `rhost` | S |
| 3 | **Call stacks and cross-process memory allocation** (phase 1b) | Shows who really called an API. An unbacked return address on process start, thread creation, registry set or file write is the strongest user-mode injection signal | Kernel logger stack tracing (`TraceSetInformation`) plus the `VIRTUAL_ALLOC` flag. Already designed in blueprint §2.1 | M |
| 4 | **Aggregate the noisy sources instead of dropping them** | Cuts volume 10–50× and keeps the baseline. Example: "process X read key K N times in 60 s" replaces N records. Registry reads, repeated file reads of the same image, and WMI-Activity are the candidates | Per-process count-and-first-seen tables in the collector. Emit an `AGGREGATE` record per window, and full records only for the first occurrence and for writes. Configurable per source | M |
| 5 | **Process facts for short-lived processes** | Fills the integrity, logon and token gaps for processes that exit within a second (often the interesting ones: `whoami`, `cmd /c ...`) | The Microsoft-Windows-Kernel-Process provider includes token details on ProcessStart in recent builds (verify on this build). It also provides `ProcessStartKey`, a boot-unique id that survives PID reuse | S |
| 6 | **Named-pipe activity** | Pipe names are a classic indicator: Cobalt Strike `msagent_*`, PsExec `PSEXESVC`, `\pipe\lsass` relays | First check why no pipe opens arrived. NPFS creates should appear as FileIo create on `\Device\NamedPipe\`. Then label them as protocol `PIPE` and add pipe server creation (`CreateNamedPipe`) from handle snapshots | S |
| 7 | **Network metadata in the sensor** (TLS SNI/ALPN/JA4, HTTP host/URL/user agent, DNS answers) | The viewer already dissects these. Doing it in the sensor gives the SIEM searchable fields without storing payload, and works when payload capture is reduced | `PACKET_META` record (blueprint §8) computed in `packet_capture.cpp` from the first bytes of each flow | M |
| 8 | **Process exit summary** | Lifetime, CPU time, peak working set, total I/O, handle and thread counts per process. A cheap, very effective behavioural baseline per binary and hash | `GetProcessTimes`, `GetProcessIoCounters`, `GetProcessMemoryInfo` at the ETW ProcessEnd (via a handle opened at start) | S |
| 9 | **Windows security event log** | Logons and failures (4624/4625), service and task installs (4697/4698), log clearing (1102), and WFP connections (5156) | `EventLogCollector` (blueprint §2.5), `EvtSubscribe` with bookmarks | M |
| 10 | **Persistence inventory** | Services, drivers, scheduled tasks, Run keys, WMI subscriptions, IFEO and COM hijacks, with change detection. A baseline of what normally auto-starts | `InventoryCollector` (blueprint §2.6) | M |
| 11 | **Triage of unbacked executable memory** | Separates JIT regions (browsers, .NET, known runtimes) from the rest, so the alert keeps its meaning | Tag regions owned by known JIT hosts, regions with a PE header, and regions referenced by thread start addresses | S–M |
| 12 | **Close the attribution gaps** | Raises the 90 % packet attribution, and the 95–99 % registry path resolution | Packets: attribute TCP by local port when the full tuple is unknown (flows older than the sensor). Registry: re-query the handle table when an unknown key object recurs | S |
| 13 | **Sensor health counters** | Content skipped for budget, frames without IP, spool age, aggregation ratios. The SIEM needs these to trust "no data" | Extend `SENSOR_STATS` | S |
| 14 | **In-process sensor** (phase 3) | TLS plaintext (Schannel), exact socket and pipe bytes, API calls with call stacks | Blueprint §4 | L |

**What not to add.** These keep coming up but are poor value or unsafe here:

* Keystrokes and screen capture: privacy, and little baseline value.
* Full packet bodies beyond the current caps: volume.
* VSS snapshots to read locked files: too heavy for continuous use.

---

## 3. Viewer: features

| # | Feature | Why | Cost |
|---|---|---|---|
| 1 | **Name resolution** (Wireshark's "resolve network addresses") | Show hostnames for IPs using the DNS answers already captured, and user names for SIDs. Makes network and process rows readable at a glance | S |
| 2 | **Expert Info dialog** | One place for alerts, failures, gaps and coverage notes, grouped by kind and process, with counts. The quickest triage entry point | S |
| 3 | **Apply as Column, and sortable columns** | Any details field becomes a list column (e.g. `cmdline`, `status`, `rhost`). Clicking a header sorts | M |
| 4 | **Process activity summary** | For one process: files written, keys set, connections, children, DLLs loaded, alerts. Wireshark's per-stream view, applied to a process | M |
| 5 | **I/O graph** | Records per second by protocol over time; click a point to jump there. Shows bursts such as Windows servicing or ransomware-like write storms | S–M |
| 6 | **Time reference and time-range filter** | Ctrl+T sets a reference record, plus `ts >= "2026-12-01 11:41"` with date literals | S |
| 7 | **Faster loading of large captures** | Parse on several cores (about 4× faster on the test machine). For multi-GB files, an index-then-load-on-demand mode | M |
| 8 | **Live capture to disk** | Save the live stream to a rolling file automatically, so records evicted from memory (1,000,000 cap) can still be reopened | S |
| 9 | **Merge multiple captures** | Open several `.jsonl` files as one timeline (multiple machines or runs) | S |
| 10 | **Record comments** | Analyst notes on records, saved alongside the capture (Wireshark packet comments) | S |
| 11 | **Export selected columns to CSV** | For reports and spreadsheets | S |
| 12 | **Dark theme** | Comfort for long sessions | S |

---

## 4. Recommended next steps

1. ~~**Decode ETW, starting with OpenProcess and PowerShell (sensor #1), plus DNS → process (sensor #2).**~~ **Done** (blueprint §11c): `HANDLE_OP` (now with the target's image), `SCRIPT`, `DNS`, `TASK` records, and `rhost` on connections. Confirmed live.
2. ~~**Aggregate registry reads and WMI chatter (sensor #4).**~~ **Done** (blueprint §11c): `AGGREGATE` records per 60 s window, first occurrence always in full, `--no-aggregate` to turn off. Confirmed live: 870,978 records folded into 82,475 aggregates in about 3 min, 2.6× less data overall. What remains, by bytes: aggregates 24 %, first-occurrence registry records 19 %, the start-up handle snapshot 14 %, file content 13 % (blueprint §11c).
3. **Check the named-pipe gap (sensor #6)** and add the process exit summary (sensor #8). Both are small.
4. **Viewer: name resolution and Expert Info (viewer #1, #2).** These make the current data much faster to read.
5. Then phase 1b (call stacks and VirtualAlloc), and the event-log and persistence collectors.

---

## 5. Bugs fixed in this pass

| Bug | Cause | Fix | Verified |
|---|---|---|---|
| **After switching display filters the list was blank until you scrolled** | The list control keeps its scroll position when its row count changes, so a shorter result was drawn scrolled past its own end. Opening another file after closing one had the same flaw | Scroll to the top while the old rows still exist, then resize, then move to the kept selection (`SwapView`) | New `--filter-test` automation: 10 filter-switch cases × file (with or without selection) and live-style replay. **Every case failed before; all pass now** |
| One malformed `creator_pid` would kill the viewer's parser thread, and loading would stop silently | `uint.Parse` on the parser thread, with no exception handling there | Safe parsing; each record is guarded, a bad line is counted and skipped, and the status bar says so | Build; the code path is covered by the guarded loop |
| A live stream faster than the viewer could grow memory without bound | Unbounded line queue | Oldest unparsed lines are shed above 1,000,000, counted as "Dropped by viewer" in the status bar | Logic review |
| High memory on large captures (about 1.9 KB per record) | Each record's raw JSON held as UTF-16, repeated strings duplicated, and up to about 1,000,000 parsed records queued for the UI | Raw line kept as UTF-8, identical strings shared, parse-ahead limited to about 100,000 records, and the build pinned to 64-bit | 1.1 GB capture: **638 bytes per record held** (600 MB for 986,663 records) |
| Status bar recounted alerts and marks across up to 1,000,000 records twice a second | Full scan on every update | Counters maintained incrementally | Build |
| Live mode erased messages such as "Found record 123" half a second later | Status message cleared on every update | Only the initial "Waiting for records..." is cleared | Build |
| `data contains` could not search ETW payloads; field-name completion missed fields first seen in a loaded file | Only `data_b64` was searched; completion was built once at start | `payload_b64` is searched too; completion is refreshed when loading finishes | Build |
| Sensor: `collector.log` gained a "frames not parseable" line every 10 s, forever | 802.11 beacons keep the unparsed-frame count rising | Logged the first time, then at most every 10 minutes | Build |
| **Sensor: live data lost when a consumer disconnected during a long spool replay** | Live batches queued in the consumer's memory behind the replay (minutes for a 2 GiB backlog) and were cleared on disconnect | During a replay new batches go to the spool behind the backlog; the switch to live happens only when the spool is empty; anything still queued at disconnect or shutdown returns to the spool | New spool self-tests; diagnostics now wait for "now live" |
| Handle-access target named "pid N" early in a capture, and the lsass alert could be missed there | The viewer resolved the target from processes it had already seen | The sensor now sends the target's image (`target_image`), cached by pid and creation time | Self-test; real capture |
| Viewer: 17 % of records flagged as failures | Each aggregate inherited the "not found" status of the registry reads it counts, doubling the routine probing failures | Aggregates are summaries and are not flagged (`agg && status != 0` finds them) | Real capture: 65,348 → 35,128 |
| Viewer: every DNS A lookup flagged as failed | Windows returns status 87 for the A half of its parallel A/AAAA query on the test machine | Shown as "no answer for this record type"; answers formatted (`CNAME host`) | Real capture |
| Viewer: filter `task` matched raw ETW records | A protocol name also fell back to a field test, and raw ETW records have a numeric `task` field | Protocol and type names test only the kind; `task != 0` still finds the ETW field | Real capture: 38 → 2 |
| Viewer: UTF-16 payloads (AMSI buffers, many file and registry contents) showed as `I.n.v.o.k.e` in the Data text line | Text preview was ASCII only | UTF-16LE is detected and shown as `Text (UTF-16)` | Synthetic AMSI record |
| `viewer\build-viewer.ps1` failed when run on its own | Windows PowerShell 5.1 leaves `$PSScriptRoot` empty inside `param()` defaults | Default output folder computed in the script body | SDK and Roslyn builds |
