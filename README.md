<div align="center">

# TheGreatCollector

**Windows endpoint telemetry for building SIEM baselines: every process, file, registry key, socket and script, with the content.**

![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078D6)
![Language](https://img.shields.io/badge/C%2B%2B-20-00599C)
![Viewer](https://img.shields.io/badge/viewer-.NET%20Framework%204.8-512BD4)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-experimental-orange)

![TgcViewer showing a capture](docs/images/viewer-main.png)

</div>

TheGreatCollector is a Windows sensor that records what processes actually do and streams it,
authenticated and encrypted, to whatever consumes it. It was built to give a SIEM a **baseline**:
a full picture of normal activity on an endpoint. It does not filter down to known-bad markers.
Its rule is *collect too much rather than too little; mark what could not be collected; never
silently drop.*

It ships with **TgcViewer**, a Wireshark-style desktop viewer for the telemetry, and
**TgcClient**, a reference consumer that writes JSON Lines.

> [!WARNING]
> This tool captures **file contents, network payloads, command lines, script text and registry data**.
> Some of it will be sensitive (credentials in scripts, documents, tokens in HTTP traffic). Deploy it only
> on systems you own or are explicitly authorised to monitor, tell the people who use those systems, and
> treat the output as confidential. See [SECURITY.md](SECURITY.md).

## Contents

- [What it records](#what-it-records)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [The viewer](#the-viewer)
- [Record format](#record-format)
- [Service options](#service-options)
- [Security model](#security-model)
- [Performance and volume](#performance-and-volume)
- [Building](#building)
- [Testing](#testing)
- [Repository layout](#repository-layout)
- [Roadmap](#roadmap)
- [Contributing](#contributing) · [License](#license)

## What it records

| Area | Records | Detail |
|---|---|---|
| Processes | `process_create`, `process_exit`, `thread_*`, `image_load` | Command line, parent and real creator (spoofed-parent detection), integrity level, logon session, user SID, remote-thread flag |
| Files | `file_create`, `file_read`, `file_write`, `file_setinfo`, `file_close` | Every operation with status. **Content**: reads are re-read (4 KiB), written ranges are read at close (64 KiB per handle), plus a whole-file SHA-256 |
| NTFS journal | `usn` | Every change on every fixed NTFS volume, including what changed while the sensor was stopped |
| Registry | `registry` | Opens, queries, enumerations and writes with full key paths; written value data is read back |
| Network | `net_connection`, `net_data`, `net_flow_end` | Per-process connections and per-packet metadata, with the remote **host name** from the process's own DNS lookups |
| Packets | `content` (`packet_out` / `packet_in`) | Payload from the in-box NDIS packet capture provider (512 B per packet, 256 KiB per flow direction), attributed to the owning process |
| DNS | `dns` | Every lookup attributed to the process that made it, with type, status and answers |
| Scripts | `script` | PowerShell script blocks (4104) and AMSI scans: the de-obfuscated content any AMSI host submitted, with the verdict |
| Handle access | `handle_op` | OpenProcess / OpenThread / TerminateProcess / SetThreadContext calls, with access mask, result and the target's image (`OpenProcess(lsass, VM_READ)` raises an alert) |
| Scheduled tasks | `task` | Registered, updated, deleted and launched tasks |
| Binaries | `image_analysis` | SHA-256, imphash, Authenticode signer, section entropy, RWX sections, suspicious imports |
| State | `snap_process`, `snap_module`, `snap_handle`, `snap_socket`, `snap_memregion` | Periodic snapshots, including unbacked executable memory regions |
| Other ETW | `etw` | WMI activity, LDAP client, .NET loader/JIT and anything else not decoded, forwarded raw |
| Repeats | `aggregate` | Repeated read-type events (registry reads, handle opens, lookups, WMI chatter) counted per 60 s window. The first occurrence is always sent in full |
| Health | `sensor_stats`, `coverage`, `policy_decision` | Lost events, queue drops, spool state, and what could not be collected for each process, and why |

Windows-signed processes are **not** excluded: a baseline needs them. Each process gets a capture
tier (full, metadata only, or excluded for the collector itself), announced by a `policy_decision` record.

## How it works

There are two sensor builds behind the same pipe protocol. A consumer that reads one reads both.

```mermaid
flowchart LR
    subgraph Kernel["Windows kernel"]
        KETW["Kernel ETW<br/>process · thread · image<br/>file I/O · registry · TCP/UDP"]
        NDIS["NDIS packet capture"]
        DRV["TgcDriver.sys<br/>(optional driver build)"]
    end
    subgraph Svc["TheGreatCollector service (LocalSystem)"]
        COL["Collectors<br/>kernel ETW · user ETW · packets · USN"]
        ENR["Content re-read · PE analysis<br/>snapshots · DNS cache"]
        AGG["Aggregator<br/>(60 s windows)"]
        PIPE["Secure pipe server"]
        SPOOL[("Encrypted spool<br/>(no consumer attached)")]
    end
    UETW["User ETW<br/>PowerShell · AMSI · DNS-Client<br/>Audit-API-Calls · TaskScheduler · WMI"]
    KETW --> COL
    NDIS --> COL
    UETW --> COL
    DRV -. driver build .-> COL
    COL --> ENR --> AGG --> PIPE
    PIPE <--> SPOOL
    PIPE -- "ECDH P-256 + AES-256-GCM<br/>\\.\pipe\TheGreatCollector" --> CLI["TgcClient<br/>JSON Lines"]
    PIPE --> VIEW["TgcViewer"]
    CLI --> SIEM["SIEM / data lake"]
```

* **User-mode build (recommended).** `TheGreatCollectorUM.exe` needs no driver, no test signing and no
  reboot. It reads the kernel through ETW, decodes events with TDH, and fills the gaps ETW leaves with
  user-mode techniques: re-reading file ranges after the fact, the NTFS change journal, and the in-box
  packet-capture provider. Design: [docs/BLUEPRINT-USERMODE.md](docs/BLUEPRINT-USERMODE.md).
* **Driver build (experimental).** `TgcDriver.sys` captures the same data from a file-system
  minifilter, object callbacks, registry callbacks and WFP, giving exact I/O buffers. It is unsigned
  and for **test-signing VMs only**. Design: [docs/BLUEPRINT.md](docs/BLUEPRINT.md).

## Quick start

You need Windows 10 or 11 (x64), an elevated PowerShell, and the [build prerequisites](#building).

```powershell
# 1. Build the user-mode package into .\dist-usermode
powershell -ExecutionPolicy Bypass -File .\build.ps1 -UserMode

# 2. Install and start the service (elevated)
powershell -ExecutionPolicy Bypass -File .\dist-usermode\install-usermode.ps1   # -AutoStart to start at boot

# 3. Stream telemetry as JSON Lines (elevated, or a member of "TheGreatCollector Readers")
& "$env:ProgramFiles\TheGreatCollector\TgcClient.exe" > telemetry.jsonl

# ...or watch it live
& "$env:ProgramFiles\TheGreatCollector\TgcViewer.exe" --live
```

To check an installation end to end, `dist-usermode\diagnose-usermode.ps1` (elevated) captures about
a minute of telemetry while performing known, harmless actions: a child process, a file round trip,
a registry key, loopback TCP and UDP, DNS lookups and a PowerShell script block. It writes everything
to `dist-usermode\diag-<timestamp>\` for inspection.

**Uninstall:** `dist-usermode\uninstall.ps1` (add `-RemoveData` to delete `%ProgramData%\TheGreatCollector`).

> [!NOTE]
> While no consumer is connected, the service spools telemetry (encrypted, capped at 2 GiB, oldest
> dropped first) and replays it to the next consumer before going live. On a busy machine the cap holds
> 15–60 minutes. Stop the service when you are not collecting.

**Just want to look?** Open the synthetic sample capture without installing anything:

```powershell
powershell -ExecutionPolicy Bypass -File .\viewer\build-viewer.ps1
.\viewer\bin\TgcViewer.exe .\samples\sample-capture.jsonl
```

## The viewer

TgcViewer is a WinForms application on .NET Framework 4.8, which ships with Windows, so it runs on
the endpoint with nothing to install. It is modelled on Wireshark:

* **Packet-list layout:** a virtual list that holds a million records (about 640 bytes each), a
  details tree, and a hex pane. Columns are No., Time, Process, Source, Destination, Protocol,
  Length and Info.
* **Display filters:** `proc == powershell.exe && (dns || http)`, `registry && class == 1`,
  `path matches "\\.dll$"`, `text contains "Invoke"`, `count > 100`, with field completion, saved
  filters and a filter reference.
* **Coloring rules** (editable), with alerts for spoofed parents, remote threads, unbacked executable
  memory, lsass memory reads, AMSI detections and sensor data loss.
* **Dissectors** for DNS, TLS ClientHello (SNI), HTTP, PowerShell script text and registry data.
* **Follow** a network stream, a file's content or a process. Jump from a record to its linked content.
* **Statistics:** protocol hierarchy, conversations, processes and a process tree.
* **Live capture** with a rate-limited, pausable display, **replay** of a saved capture, and several
  time formats.

<p align="center"><img src="docs/images/viewer-process-tree.png" width="720" alt="Process tree"></p>

```text
TgcViewer.exe [file.jsonl]                    open a capture
TgcViewer.exe --live                          capture from the local service (via TgcClient)
TgcViewer.exe --replay file.jsonl --rate 500  play a capture back as if it were live
              --filter "<display filter>"     start with a filter
```

## Record format

On the wire, each record is a fixed C struct with a common header (`Size`, `Type`, `Flags`,
`Sequence`, FILETIME `Timestamp`, `ProcessId`, `ThreadId`), followed by variable-length strings and
byte arrays addressed by `{Offset, Length}` pairs. The definitions are in
[`common/tgc_protocol.h`](common/tgc_protocol.h). New fields are only ever **appended**, so older
readers keep working.

`TgcClient` turns each record into one JSON object per line:

```json
{"type":"handle_op","seq":1020,"src":"etw","ts":134405064084000000,"pid":6000,"tid":6001,"flags":"0x8100",
 "target_pid":700,"target_tid":0,"object":"process","op":"open","access":"0x1410","access_granted_req":"0x1410",
 "dup_src_pid":0,"dup_dst_pid":0,"status":"0x0","api":"OpenProcess","target_image":"C:\\Windows\\System32\\lsass.exe"}
```

`seq` is a gap-free sequence number per service run, so a consumer can prove nothing was lost.
`flags` records where each record came from (ETW, packet capture, re-read content) and what is
missing (truncated, unavailable, metadata-only tier). [`samples/sample-capture.jsonl`](samples/sample-capture.jsonl)
has an example of every record type.

## Service options

The service runs as `TheGreatCollector` (LocalSystem). Options go on its command line
(`sc config TheGreatCollector binPath= "...TheGreatCollectorUM.exe --no-packets"`), or run it in
the foreground with `--console`.

| Option | Effect |
|---|---|
| `--console` | Run in the foreground instead of as a service |
| `--no-file-content` | Do not re-read file content (operations are still recorded) |
| `--no-packets` | Disable NDIS packet capture |
| `--no-usn` / `--usn-all` | Disable the change-journal reader / record every journal reason, not just closes |
| `--no-registry` / `--no-registry-reads` | No registry events / writes only |
| `--no-file-io` | No per-operation file events |
| `--no-network` / `--no-net-packets` | No network events / connections only, no per-packet metadata |
| `--no-aggregate` | Send every repeat in full instead of counting it |
| `--no-handles`, `--no-memory`, `--all-memory` | Snapshot handles / memory regions / every region (default: executable only) |
| `--snapshot-minutes N` | Periodic snapshot interval |
| `--no-etw` | Disable the user-mode ETW providers (PowerShell, AMSI, DNS, ...) |
| `--no-spool` | Do not keep telemetry while no consumer is connected |
| `--no-tiering` | Capture every process at full tier |

The service logs to `%ProgramData%\TheGreatCollector\collector.log`.

## Security model

The telemetry is about as sensitive as data gets, so the channel is defended in layers:

1. **Local only.** `PIPE_REJECT_REMOTE_CLIENTS`, and a DACL that denies network logons.
2. **Access control.** Only SYSTEM, Administrators, and the optional local group `TheGreatCollector Readers`
   (`install-usermode.ps1 -ReadersGroup`) can connect. The client's token is checked again on connect, and
   every connection is logged with the client's image path.
3. **No squatting.** `FILE_FLAG_FIRST_PIPE_INSTANCE`: if anything owns the pipe name first, the service
   refuses to start.
4. **Authenticated, encrypted channel.** ECDH P-256 key agreement, signed with the service's ECDSA identity
   key. Clients pin the public key (`%ProgramData%\TheGreatCollector\pipe_identity.pub`). Frames use
   AES-256-GCM with replay protection.
5. **Bounded memory.** Per-client queues are capped. A stalled consumer cannot exhaust the service, and
   anything it misses shows up as a sequence gap.
6. **Spool at rest.** AES-256-GCM segments under a DPAPI key that only SYSTEM can unwrap, in a SYSTEM-only
   directory. A tampered segment fails authentication and is not replayed.

The limits of a user-mode sensor (ETW can be tampered with by an administrator; PPL providers such
as Threat-Intelligence are out of reach) are discussed in
[docs/BLUEPRINT-USERMODE.md §7.3](docs/BLUEPRINT-USERMODE.md).

## Performance and volume

Measured on a busy Windows 10 laptop (4 NTFS volumes, Wi-Fi) with all sources enabled:

| | |
|---|---|
| Kernel ETW events processed | about 1.8 M/min, 0 lost |
| Telemetry sent, before aggregation | about 135 MB/min (233,000 records/min) |
| With aggregation | 2.6× less. Registry reads alone shrank 7.5× (855,000 reads became 82,000 aggregates in 3 min) |
| Spool replay | 1 GB in about 64 s |
| Viewer | about 30,000 lines/s to load, about 640 bytes per record held |

The largest remaining sources are first-occurrence registry reads and re-read file content. Tune with
the [options](#service-options) above, and see [docs/FEATURE-ASSESSMENT.md](docs/FEATURE-ASSESSMENT.md).

## Building

| Component | Requires |
|---|---|
| Service and client | Visual Studio 2026 with *Desktop development with C++* (MSVC v145, C++20, Windows SDK) |
| Viewer | The .NET SDK, **or** just Visual Studio (`build-viewer.ps1` falls back to Roslyn against the in-box .NET Framework 4.8) |
| Kernel driver (optional) | WDK 10.0.26100, a test-signing VM |

```powershell
.\build.ps1 -UserMode          # user-mode package -> .\dist-usermode
.\build.ps1                    # driver build      -> .\dist  (WDK required; see docs/BLUEPRINT.md)
.\viewer\build-viewer.ps1      # viewer only       -> .\viewer\bin
```

Everything builds at `/W4` with no warnings. The viewer builds with warnings as errors. With Visual
Studio 2022, add `-PlatformToolset v143` (CI does this automatically when the runner has no VS 2026).

<details>
<summary><b>Driver build (test VMs only)</b></summary>

`.\build.ps1` builds the driver-based service, the client and `TgcDriver.sys`, and stages `.\dist`.
The driver is **unsigned**. `dist\sign-test.ps1` test-signs it, and `dist\install.ps1 -TrustTestCert`
installs it on a machine with test signing enabled. `install.ps1` refuses to run on what looks like
a physical machine unless `-AllowPhysicalMachine` is given. Never run a test-signed driver on a
machine you care about.

</details>

## Testing

Offline self-tests need no elevation and no installed service:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\build-tests.ps1
```

* `phase2_selftest`: the encrypted spool (round trip, restart, interrupted replay, tampering, appends
  during a replay), file-content eligibility and re-read rules, and packet parsing (Ethernet,
  802.11 + SNAP, VLAN + IPv6, rejected frames).
* `etw_decode_selftest`: hand-built events with the real manifest layouts go through the real decoders
  (handle access, PowerShell, AMSI, DNS, tasks), plus the DNS cache, target-image resolution and
  aggregation counts.

End to end, run `deploy\diagnose-usermode.ps1` on a test machine (see [Quick start](#quick-start)).

## Repository layout

```text
common/      wire protocol (tgc_protocol.h) and the secure channel, shared by every component
service/     the collector service: ETW collectors and decoder, content, packets, USN, spool, pipe server
driver/      optional kernel sensor (minifilter, callbacks, WFP)
client/      TgcClient: reference consumer, JSON Lines
viewer/      TgcViewer: Wireshark-style viewer (C#, WinForms)
deploy/      install, uninstall, diagnostics and test-signing scripts
tests/       offline self-tests
samples/     synthetic sample capture
docs/        design documents and assessment
```

## Roadmap

* **In-process sensor (phase 3):** a DLL injected into processes for exact socket and pipe bytes, TLS
  plaintext (Schannel), and dynamic API calls with call stacks.
* Call stacks and cross-process memory allocation from kernel ETW.
* Named-pipe activity, a per-process exit summary, the Windows Security event log, and a persistence inventory.
* Network metadata (TLS SNI/JA4, HTTP host) computed in the sensor.
* Viewer: name resolution, Expert Info, Apply as Column, I/O graph.

[docs/FEATURE-ASSESSMENT.md](docs/FEATURE-ASSESSMENT.md) has the ranked list with rationale.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), especially the rules for changing
the wire protocol. Please report security issues privately, as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
