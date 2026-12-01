# TheGreatCollector (user mode) Blueprint

A **driverless** variant of TheGreatCollector. It runs entirely in user mode, with no kernel
code and nothing to sign as a driver. It continuously records:

* every process, thread and image;
* file handles, plus file reads and writes **with their content**;
* sockets, plus what is sent and received;
* registry activity;
* memory-injection evidence and suspicious Win32 API use, both static (imports) and dynamic (actual calls).

It streams everything over the existing authenticated, encrypted named pipe.

The output is for training a SIEM **baseline**, so the rule is the same as the kernel design:
**collect everything, mark what you could not collect, and never silently filter.**

> This document replaces only the *driver layer* of `BLUEPRINT.md`. The pipe protocol, the
> secure channel, PE analysis, snapshots, tiering and the reference client stay as they are,
> and the wire format stays compatible. A consumer that reads the kernel build reads this one too.

---

## 0. Decisions at a glance

| Question | Decision | Why |
|---|---|---|
| Language | **C++20** for the service and the in-process sensor DLL. C# is acceptable for downstream consumers only | ETW real-time consumption, NT native APIs, inline hooks and an injectable DLL with no runtime dependency all need native code. The existing service is C++20 |
| Primary telemetry backbone | **ETW**: a private *system logger* session (kernel events) plus manifest providers | The only user-mode source that the kernel produces and that processes cannot bypass by unhooking or direct syscalls |
| "What was read/written" for files | **Re-read** the reported byte range from disk asynchronously (all processes). Exact buffers come from the **in-process sensor** where it is loaded | ETW gives offset and length but not bytes |
| "What was sent/received" on sockets | **In-process sensor** (Winsock/AFD plus SSPI plaintext) and **in-box packet capture** (NDIS-PacketCapture / PktMon ETW) attributed by 5-tuple | No user-mode equivalent of WFP stream callouts exists |
| Suspicious Win32 API | Four layers: static imports, kernel-ETW behaviour, in-process call records with **call-stack provenance**, and memory forensics | Each layer covers the others' blind spots |
| Windows-signed processes | **Not excluded.** Same three tiers as today. Signed Windows components get every event but no content re-reads and **no injection** | LOLBins and svchost-hosted code are where intrusions live. Injection into core OS processes is a stability risk |
| Transport | Existing `\\.\pipe\TheGreatCollector`: ECDH P-256, pinned ECDSA identity, AES-256-GCM, strict sequencing. Plus a few hardening additions (§7) | Already built and tested |
| Trust model | Every record carries its **source** (ETW / re-read / in-process / scanner / event log). In-process records are marked **untrusted** | Malware controls its own address space. ETW is the ground truth that in-process data is checked against |

---

## 1. Architecture

```
                          ┌──────────────────────── Windows kernel (unmodified, no 3rd-party driver) ─────────────────┐
                          │  ETW system logger │ Kernel-* providers │ NDIS-PacketCapture/PktMon │ USN journal │ EventLog│
                          └───────┬───────────────────┬───────────────────────┬─────────────────┬───────────┬────────┘
                                  │ real time         │                       │                 │           │
┌─────────────────────────────────▼───────────────────▼───────────────────────▼─────────────────▼───────────▼───────────┐
│ TheGreatCollector.exe  (C++20, LocalSystem service, auto-start)                                                          │
│                                                                                                                          │
│  KernelEtwCollector ──► ProcessTable (pid+StartKey, TID→PID, FileObject→name, flows)                                    │
│     │  process/thread/image/file/registry/tcpip/udp/virtual-alloc + call stacks       ▲                                │
│     ▼                                                                                  │                                │
│  Normaliser ──► TGC records (same structs as the driver emitted) ──┐                   │                                │
│     │                                                                │                   │                                │
│     ├─► ContentReconstructor (async re-read of file ranges, ──────►│                   │                                │
│     │     close-time extent capture, whole-file hash/evidence)      │                   │                                │
│     ├─► PacketAttributor (raw frames → TCP reassembly → pid) ──────►│                   │                                │
│     ├─► Enrichment (PE analysis, signature, tier policy) ──────────►│                   │                                │
│     ├─► MemoryScanner (triggered + periodic) ──────────────────────►│                   │                                │
│     └─► InjectionManager ──► tgcsensor{64,32}.dll in target ───────┘ ◄── shared-memory ring (handle-duplicated, unnamed) │
│  UserEtwCollector (DNS, PowerShell, AMSI, WMI, WinINet, WinHTTP, ...) ─►│                                                │
│  EventLogCollector (Security 4688/4624/5156/4697/4698, Defender, Sysmon if present) ─►│                                  │
│  UsnJournalReader (gap filler, survives sensor downtime) ─►│                                                             │
│  Snapshotter (existing: processes, modules, handles, sockets, memory) ─►│                                                │
│  InventoryCollector (services, tasks, WMI subscriptions, autoruns, drivers, firewall, Defender exclusions) ─►│           │
│  TamperMonitor (ETW sessions alive, providers enabled, ntdll/amsi patch checks, heartbeat) ─►│                          │
│                                                     ▼                                                                    │
│                       BatchingSink ──► DiskSpool (encrypted, bounded) ──► PipeServer  \\.\pipe\TheGreatCollector         │
└──────────────────────────────────────────────────────────────────────────────────────────────┬───────────────────────────┘
                                                        ECDH P-256 + pinned ECDSA + AES-256-GCM │
                                                                                                ▼
                                                     TgcClient.exe ──► JSON Lines / OCSF ──► SIEM forwarder
```

### Repository changes

| Path | Status | Purpose |
|---|---|---|
| `common/tgc_protocol.h` | **extend** (additive only, §8) | new record types and source flags; existing structs unchanged |
| `common/secure_channel.*` | keep | handshake and framing |
| `service/driver_link.*` | **drop from the user-mode build** (`TGC_USERMODE_ONLY`) | replaced by the collectors below |
| `service/kernel_etw.*` | new | system-logger session, decoding, `ProcessTable` |
| `service/content.*` | new | `ContentReconstructor` |
| `service/packet.*` | new | `PacketAttributor` (capture provider, TCP reassembly, 5-tuple → pid) |
| `service/memscan.*` | new | `MemoryScanner` (extends `Snapshotter::Memory`) |
| `service/inject.*`, `service/sensor_link.*` | new | `InjectionManager` and the shared-memory ring reader |
| `service/eventlog.*`, `service/usn.*`, `service/inventory.*`, `service/tamper.*`, `service/spool.*` | new | as named |
| `service/etw_collector.*` | **extend** | more providers, resolved by name (§2.4) |
| `service/enrichment.*`, `pe_analysis.*`, `snapshot.*`, `pipe_server.*`, `main.cpp` | keep and adapt | `Enrichment` pushes its tier to `ContentReconstructor` and `InjectionManager` instead of to the driver |
| `sensor/` | new | `tgcsensor.dll` (x64 and x86/WOW64; ARM64 later), built on Microsoft Detours (MIT) or MinHook (BSD) |
| `driver/` | untouched | stays as the kernel option; the user-mode build doesn't reference it |

---

## 2. Data sources and what each one gives

### 2.1 Kernel ETW: the trusted backbone (`KernelEtwCollector`)

A **private system-logger session** (`EVENT_TRACE_SYSTEM_LOGGER_MODE`, Windows 8+). It does not
take the single "NT Kernel Logger" slot, so it coexists with xperf, Process Monitor and other tools. It runs as
LocalSystem with `SeSystemProfilePrivilege`.

| Enable flag / provider | Events used | What we get | Replaces driver feature |
|---|---|---|---|
| `EVENT_TRACE_FLAG_PROCESS` | Process Start/End/DCStart | pid, parent pid, **command line**, user SID, session, image file name, exit status. **The ETW header pid is the real creator** while the payload `ParentId` is the (spoofable) parent, so PPID spoofing stays detectable | `PROCESS_CREATE/EXIT` |
| `EVENT_TRACE_FLAG_THREAD` | Thread Start/End | tid, **Win32StartAddr**, stack base. **Header pid ≠ payload pid means a remote thread** (CreateRemoteThread / NtCreateThreadEx / RtlCreateUserThread) | `THREAD_CREATE/EXIT` |
| `EVENT_TRACE_FLAG_IMAGE_LOAD` | Image Load/Unload | base, size, path, checksum, time stamp, signature level (where present) | `IMAGE_LOAD` (incl. driver loads, pid 0/4) |
| `EVENT_TRACE_FLAG_FILE_IO` + `FILE_IO_INIT` | FileIo Create, Read, Write, SetInfo, Delete, Rename, Cleanup, Close, DirEnum, FSControl, OpEnd | FileObject, **FileKey**, offset, IoSize, flags, create options/disposition, status (OpEnd), dir-enum patterns, FSCTL codes | `FILE_CREATE/IO/SETINFO/CLEANUP` + **directory enumeration and FSCTLs** (a kernel-backlog item, free here) |
| `EVENT_TRACE_FLAG_DISK_FILE_IO` | FileIo Name / FileRundown | FileObject → name mapping, including files opened before the session started | name resolution |
| `EVENT_TRACE_FLAG_REGISTRY` | Registry Create/Open/SetValue/DeleteValue/DeleteKey/QueryValue/EnumerateKey/SetSecurity, KCB rundown | key path, value name, status, pid/tid. **Data via `Microsoft-Windows-Kernel-Registry`** (below) or a re-read | `REGISTRY` |
| `EVENT_TRACE_FLAG_NETWORK_TCPIP` | TcpIp/UdpIp Send, Recv, Connect, Accept, Disconnect, Retransmit, Reconnect (v4 and v6) | **pid**, 5-tuple, sizes, sequence numbers | `NET_CONNECTION`, `NET_FLOW_END`, per-packet sizes |
| `EVENT_TRACE_FLAG_VIRTUAL_ALLOC` | VirtualAlloc / VirtualFree | base, size, allocation type, target pid. **Header pid ≠ target pid means cross-process allocation** (the first step of classic injection) | new (`VIRTUAL_ALLOC`) |
| `EVENT_TRACE_FLAG_ALPC` (optional, off by default) | ALPC send/receive | inter-process RPC/COM edges | new |
| **Stack tracing** (`TraceSetInformation(TraceStackTracingInfo)`) on ProcessStart, ThreadStart, ImageLoad, FileCreate, RegSetValue, VirtualAlloc, TcpConnect | StackWalk events | **user- and kernel-mode return addresses for each of those events**. `ProcessTable` resolves each frame to a module, or marks it **UNBACKED** (private executable memory). This is the single strongest user-mode signal for "who really called this" | new (`STACK`) |

Manifest providers enabled on the same session. All four GUIDs are stable across Windows 10 and 11:

| Provider | GUID | Used for |
|---|---|---|
| Microsoft-Windows-Kernel-Process | `22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716` | **ProcessStartKey** (a boot-unique process id that cannot be reused), process/thread/image with clean pids, job and PE timestamps |
| Microsoft-Windows-Kernel-File | `EDD08927-9CC4-4E65-B970-C2560FB5C289` | file operations with a correct issuing pid/tid. The classic FileIo events often carry pid −1 and must be mapped through TID→PID. This provider is primary and classic FileIo is the fallback |
| Microsoft-Windows-Kernel-Network | `7DD42A49-5329-4832-8DFD-43D979153A88` | TCP/UDP with pid, as a cross-check of the classic TcpIp events |
| Microsoft-Windows-Kernel-Registry | `70EB4F03-C1DE-4F73-A051-33D13D5413BD` | SetValueKey with value type and size. On builds whose manifest includes captured data, it also carries the **first bytes of the new and previous value**. Otherwise `ContentReconstructor` re-reads the value |

Correlation that the driver used to supply, now rebuilt by `ProcessTable`:

* **Process identity** is `(pid, CreateTime)` as before, and `ProcessStartKey` is added as a new header extension (§8). Every record is stamped with both.
* **TID → PID** is built from Thread DCStart/Start/End. This is needed because some kernel events report pid −1.
* **FileObject → (FileKey, name, opening pid, access, share)** is built from FileCreate and FileRundown, and evicted on Close. Read/Write/SetInfo records get their path from here.
* **Flow id** is the 5-tuple plus pid plus first-seen time, and ties together connect, send/recv, packet payload and disconnect.
* The session runs at `ClientContext = 2` (system time). All timestamps are UTC FILETIME, the same clock as the snapshots and the kernel build.

### 2.2 File content (`ContentReconstructor`)

ETW reports "pid 1234 read 4096 bytes at offset 8192 of `C:\x\y.db`" **after** the fact, without the bytes.
Content therefore arrives as a **separate `CONTENT` record** that references the metadata record (§8).
The metadata is never delayed or lost because content is slow.

| Operation | Strategy | Fidelity flag |
|---|---|---|
| **Write** | Merge the written extents per FileObject. On **Cleanup/Close**, read the final bytes of those extents (capped per op and per file), plus a **SHA-256 of the whole file** when it was modified (capped at 256 MiB by default). Optional **evidence copy** of small modified executables and scripts (`.exe .dll .sys .ps1 .js .vbs .hta .lnk .bat`, ≤ 16 MiB) to `%ProgramData%\TheGreatCollector\evidence` (encrypted, bounded) | `RECONSTRUCTED`: bytes as on disk at close, normally identical to what was written |
| **Read** | Read the same `(offset, length)` range immediately after the event (capped, default 4 KiB). Content is deduplicated by `(FileKey, offset, length, LastWriteTime, USN)`, so a DLL read 10 000 times is fetched once | `RECONSTRUCTED`: correct unless the range was rewritten between the read and the re-read. The record carries the file's LastWriteTime at re-read so the SIEM can see the risk |
| **Delete / rename / truncate** | Before a pending delete completes nothing can be done in user mode, so only metadata is kept. The whole-file hash is taken at the *last close before delete* where possible | `DATA_UNAVAILABLE` with the reason `deleted` |
| **Locked files** (hives, `ntds.dit`, page file) | Open with `FILE_FLAG_BACKUP_SEMANTICS` and `SeBackupPrivilege`. On a sharing violation, mark the content unavailable. **No VSS snapshots** (too heavy for continuous use) | `DATA_UNAVAILABLE` with the reason `sharing` |

Hard safety rules. The code enforces these; they are not configuration:

1. **Only re-read regular files on local fixed volumes.** Never re-read named pipes or mailslots, devices (`\Device\Afd`, `ConDrv`, `\Device\NamedPipe`), alternate data streams in `$Extend`, or anything on `\Device\Mup` (SMB). Reading a pipe or device *consumes or changes* data and would break the application. Remote files are opt-in (`--reread-remote`) because a re-read generates network traffic.
2. Open read-only with `FILE_SHARE_READ|WRITE|DELETE` so the owning application is never blocked. Open through `NtCreateFile` with `FILE_OPEN_REQUIRING_OPLOCK`, and on an oplock break close and back off so the owner wins. Set the I/O priority hint to *very low*. Call `SetFileTime(h, nullptr, &{0xFFFFFFFF,0xFFFFFFFF}, nullptr)` so the re-read does not change *last access* time, which would corrupt forensic evidence.
3. Apply a global re-read budget (default 32 MiB/s and 2 000 ops/s). Over budget, skip the content (metadata is still emitted) with `DATA_UNAVAILABLE` and the reason `budget`, and count it in `SENSOR_STATS`.
4. The service never re-reads its own spool, log or evidence files (feedback loop).

`UsnJournalReader` reads `FSCTL_READ_USN_JOURNAL` on every NTFS/ReFS volume. It is the
**durable gap filler**: it records create/write/rename/delete reasons per file even while the
service was stopped, crashed, or dropped ETW buffers. On start it resumes from its last USN.

### 2.3 Socket content (`PacketAttributor` + in-process sensor)

Socket content has two complementary paths. Coverage is recorded per flow.

**A. In-box packet capture (every process, no injection)**
- Enable `Microsoft-Windows-NDIS-PacketCapture` on a dedicated session. This is the Microsoft capture filter behind `netsh trace start capture=yes`, so it is an in-box component and installs no third-party driver. On Windows 10 2004+ and 11, the PktMon component is an alternative and also sees **loopback** traffic. Pick at runtime and record which one in `SENSOR_STATS`.
- Truncate frames to a snap length (default 512 B per packet, so headers, TLS ClientHello and most C2 beacons fit). Reassemble TCP in user mode up to the per-flow budget (default 256 KiB per direction, as in the kernel build).
- Attribute to a pid by matching the 5-tuple against the TcpIp/UdpIp ETW events (§2.1), with `GetExtendedTcpTable` and `GetExtendedUdpTable` as a fallback. Records carry `AttributionConfidence` (exact 5-tuple and time / table lookup / unattributed).
- Parse lightly in the service and emit the raw bytes as well: DNS, HTTP/1.x request line and headers, **TLS ClientHello (SNI, ALPN, JA4)**, SMB2 command and path, LDAP bind, Kerberos. The SIEM gets both raw and parsed data.
- Limits: TLS payload is ciphertext. Capture costs CPU at high throughput, so the capture filter is limited to non-local-subnet traffic plus selected ports when the budget is hit.

**B. In-process sensor (where injected, §4)**
- It hooks Winsock and the AFD layer underneath it (`NtDeviceIoControlFile` on `\Device\Afd`, which covers every Winsock call path, including raw `WSASend`/`WSARecv`, overlapped I/O and `TransmitFile`).
- It hooks **SSPI `EncryptMessage`/`DecryptMessage`** to get **TLS plaintext** for everything that uses Schannel: WinHTTP, WinINet, .NET `SslStream` on Windows, PowerShell, Office and most Windows components. BoringSSL (Chrome, Edge) and NSS (Firefox) are not covered. For those, the optional `SSLKEYLOGFILE` key log plus path A lets the SIEM side decrypt (off by default because the keys are sensitive).
- Records are `NET_DATA` with source `INPROC` and the real socket handle, so they join path A on the 5-tuple.

### 2.4 User-mode ETW providers (`UserEtwCollector`, extends `etw_collector.cpp`)

Existing providers: DNS-Client, PowerShell (4104 script blocks), **AMSI (de-obfuscated content)**,
Kernel-Audit-API-Calls, WMI-Activity, TaskScheduler, LDAP-Client, DotNETRuntime (Loader|Jit).

Add the following. **Resolve GUIDs by name at startup** with `TdhEnumerateProviders`, so a
provider missing on an older build is logged and skipped, not misconfigured:

| Provider | Why |
|---|---|
| Microsoft-Windows-WinINet, Microsoft-Windows-WinHttp, Microsoft-Windows-WebIO | URLs, verbs, headers and status per process, including HTTPS (logged before encryption) |
| Microsoft-Windows-Winsock-AFD | socket create/bind/connect/close with pid, including sockets that send nothing |
| Microsoft-Windows-TCPIP (selected keywords) | connection state changes, port exhaustion, listener creation |
| Microsoft-Windows-Schannel-Events / CAPI2 | TLS handshake results and certificate-chain validation (self-signed C2) |
| Microsoft-Windows-RPC (endpoint keywords) | RPC interface UUID + opnum per call: lateral movement (PsExec/SCM, DCOM, Task Scheduler, DRSUAPI/DCSync) |
| Microsoft-Windows-SMBClient / SMBServer | remote file access, admin shares |
| Microsoft-Windows-Security-Kerberos / NTLM (operational) | ticket requests, NTLM fallbacks (roasting, relays) |
| Microsoft-Windows-Win32k (selected keywords, opt-in) | window/hook/input APIs (SetWindowsHookEx, GetAsyncKeyState usage): keylogging markers. High volume, so it is off by default |
| Microsoft-Windows-Shell-Core, Microsoft-Windows-Kernel-PnP | user-initiated launches; USB and device arrival |
| Microsoft-Windows-CodeIntegrity, Microsoft-Windows-AppLocker / WDAC | blocked or unsigned image loads, policy audits |
| Microsoft-Windows-Windows Defender (operational) via event log | detections, exclusion changes, real-time protection toggles |

`Microsoft-Windows-Threat-Intelligence` remains **out of reach** without Microsoft PPL/ELAM signing,
as in `BLUEPRINT.md` §2.3. The in-process sensor and VirtualAlloc/stack ETW cover most of the same ground.

### 2.5 Windows event logs (`EventLogCollector`)

Use `EvtSubscribe`, with bookmarks persisted so no events are lost across restarts. Each event is emitted as `EVENTLOG`
(rendered XML plus provider and record id).
* **Security:** 4688 (with command line), 4624/4625/4634/4672, 4697/7045 (service install),
  4698–4702 (scheduled tasks), 4657 (registry value change, needs a SACL), 4663 (object access),
  **5156/5158 (WFP-permitted connections with application path: process-attributed network
  without a driver)**, 1102 (log cleared).
* **System, Defender Operational, PowerShell Operational, TaskScheduler Operational,
  Sysmon Operational** (if installed, ingested as-is; it does not replace this sensor).
* `deploy\install.ps1 -AuditPolicy` sets the advanced audit subcategories and the
  command-line-in-4688 policy. This changes system configuration, so it is **opt-in** and logged.

### 2.6 Snapshots and inventory (existing `Snapshotter` + new `InventoryCollector`)

Keep everything `snapshot.cpp` already does: processes, modules, **all handles with names**,
sockets, executable memory regions. Make these changes:

* **Handle deltas every 30 s** for Process, Thread, Token, Section, File, Key, Mutant and ALPC handles, with a full snapshot every 15 min. This partly replaces `ObRegisterCallbacks`, which only a driver can register. Kernel-Audit-API-Calls OpenProcess/OpenThread events (with desired access) give the real-time part, so a cross-process handle that opens and closes within 30 s is still seen.
* **Per-process detail** (on start, then periodically):
  * Token: user, groups, enabled privileges, integrity, elevation type, AppContainer, and impersonating threads.
  * PEB: full command line, current directory, **environment block** (capped at 32 KiB; `COR_PROFILER`, `__COMPAT_LAYER` and `PATH` hijacks show up here), image base vs PEB image base.
  * Mitigation policies (`GetProcessMitigationPolicy`: CIG, ACG, CFG, DEP, child-process policy), protection level, job, window station and desktop, hosted services (svchost), I/O counters (`GetProcessIoCounters`), CPU, working set, handle/GDI/USER counts, and top-level and hidden windows.
* **InventoryCollector** (at start, every 60 min, and when the matching registry or file ETW events fire):
  services and drivers (with binary signer), scheduled tasks (full XML), **WMI permanent
  subscriptions** (`__EventFilter`, `__EventConsumer`, `__FilterToConsumerBinding`), Run/RunOnce,
  Winlogon, IFEO (Debugger, GlobalFlag, VerifierDlls), AppInit/AppCert DLLs, LSA
  packages/notification packages, COM `InprocServer32` overrides in HKCU, startup folders,
  BITS jobs, firewall rules, Defender exclusions and settings, installed root certificates, and
  local users and groups. Each item is a `PERSISTENCE_ITEM` with a content hash, so the SIEM
  baselines *changes*.

---

## 3. Suspicious Win32 API coverage (four layers)

| Layer | Source | Coverage | Bypassable by |
|---|---|---|---|
| **L1 Static capability** | `pe_analysis.cpp` (existing): imports, delay imports, imphash, entropy, sections, signature, ~270 APIs in 17 categories. **New:** also scan for API-name strings and hashed-API patterns (ROR13/CRC32 tables), which reveal resolution through GetProcAddress | every image that runs or loads | packing, runtime resolution |
| **L2 Kernel behaviour** | kernel ETW (§2.1): remote threads, cross-process VirtualAlloc, image loads, file/registry/network operations, **with call stacks**, plus Kernel-Audit-API-Calls (OpenProcess/OpenThread/TerminateProcess/SetContextThread with access masks) | every process, including protected ones | nothing in user mode, short of an admin stopping the session (detected by `TamperMonitor`) |
| **L3 Actual calls** | `tgcsensor.dll` hooks (§4): arguments, return value, **return address and a 32-frame stack, each frame tagged with its module or UNBACKED** | injected processes | direct or indirect syscalls, unhooking. **This is detected:** ETW shows the operation and the sensor did not (§4.4) |
| **L4 Memory forensics** | `MemoryScanner` (§5): unbacked RX/RWX memory, PE headers in private memory, module stomping, hollowing, patched `ntdll`/`amsi`/`EtwEventWrite` prologues, threads starting in unbacked memory | every process the service can open (`PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ`) | protected processes (recorded as coverage gaps) |

The SIEM gets **all four for the same process, keyed by `(pid, CreateTime, StartKey)`**. That is
the baseline: what "normal" capability, behaviour and call provenance look like for each
binary and hash.

---

## 4. In-process sensor (`tgcsensor.dll`)

### 4.1 Hooked surface

Hooks sit as low as practical (ntdll `Nt*`) so that every Win32 wrapper is covered. Higher-level hooks are added only where they add meaning (plaintext, URLs, resolved names).

| Category | APIs (hook point) | Recorded beyond args/return/stack |
|---|---|---|
| File | `NtCreateFile`, `NtOpenFile`, `NtReadFile`, `NtWriteFile`, `NtSetInformationFile`, `NtQueryDirectoryFile(Ex)`, `NtFsControlFile` | **exact bytes** read and written (capped), including **named pipes and devices** (which the re-reader must never touch) |
| Sockets | `NtDeviceIoControlFile` on AFD (all Winsock I/O), `connect`/`WSAConnect`, `getaddrinfo`/`GetAddrInfoW`/`DnsQuery_W` | exact bytes sent and received, resolved names |
| TLS / HTTP | `sspicli!EncryptMessage`/`DecryptMessage`, `WinHttpSendRequest`/`WinHttpReadData`, `HttpSendRequestW`/`InternetReadFile` | **plaintext** requests and responses (capped) |
| Memory / injection | `NtAllocateVirtualMemory(Ex)`, `NtProtectVirtualMemory` (**RW→RX transitions**), `NtWriteVirtualMemory`, `NtReadVirtualMemory` (lsass target!), `NtMapViewOfSection(Ex)`, `NtUnmapViewOfSection`, `NtCreateThreadEx`, `NtQueueApcThread(Ex)`, `NtSetContextThread`, `NtSuspendThread`/`NtResumeThread`, `NtOpenProcess`/`NtOpenThread` | target pid, access mask, protection, and the first 256 bytes of cross-process writes |
| Dynamic resolution | `LdrLoadDll`, `LdrGetProcedureAddress(ForCaller)`, `LdrGetDllHandle` | **which APIs were resolved at run time**, the part L1 cannot see |
| Execution | `NtCreateUserProcess`, `CreateProcessInternalW`, `ShellExecuteExW`, `CoCreateInstance(Ex)` (CLSID, IID), `OpenSCManagerW`/`CreateServiceW`/`StartServiceW` | full command line, COM class (MMC20, ShellWindows, WMI, Task Scheduler) |
| Registry | `NtSetValueKey`, `NtQueryValueKey`, `NtDeleteKey`/`NtDeleteValueKey`, `NtRenameKey`, `NtSaveKey` | **exact value data** |
| Token / privilege | `NtAdjustPrivilegesToken`, `NtDuplicateToken`, `ImpersonateLoggedOnUser`, `LogonUserW`, `CreateProcessWithTokenW`, `NtSetInformationThread(ThreadImpersonationToken)` | privilege names, token origin |
| Credential access | `CryptUnprotectData`, `LsaCallAuthenticationPackage`, `SamConnect`/`SamrQueryInformationUser`, `CredEnumerateW`, `VaultEnumerateItems` | caller module and stack (blobs are never logged) |
| Crypto (ransomware) | `BCryptEncrypt`, `CryptEncrypt`, `BCryptGenerateSymmetricKey` | algorithm, sizes, rate |
| Spying | `SetWindowsHookExW`, `GetAsyncKeyState`/`GetKeyState` (aggregated), `RegisterRawInputDevices`, `GetClipboardData`, `BitBlt`/`PrintWindow` from screen DCs | rate and caller |
| Anti-analysis / evasion | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess(ProcessDebugPort/Flags)`, `NtSetInformationThread(ThreadHideFromDebugger)`, `NtDelayExecution` (long sleeps from unbacked code), `NtQuerySystemInformation` (process/module enumeration classes) | — |

Volume control in the sensor: high-rate calls (`NtReadFile` on the same handle, `GetAsyncKeyState`,
`NtDelayExecution`) emit the **first N calls in full** per (API, caller module). After that they produce one
`API_SUMMARY` every 10 s (count, bytes, distinct targets). Nothing is dropped silently; the summary
says how many full records were elided.

### 4.2 Injection policy and mechanism (`InjectionManager`)

| Process class | Injected? |
|---|---|
| Protected (PPL/PP: lsass with RunAsPPL, csrss, smss, services, wininit, MsMpEng, ...) | **No.** It is impossible from user mode. ETW-only coverage is recorded |
| Processes with **Code Integrity Guard** (Microsoft-only DLLs, e.g. Edge/Chrome sandboxed children), or with ACG blocking hook trampolines | **No.** The load would fail; this is recorded |
| The `METADATA` tier (Windows components outside the LOLBin list) | **No** by default, for stability. Opt in with `--inject-windows` |
| `FULL` tier: unsigned, third-party, invalid signature, **LOLBins** (powershell, rundll32, regsvr32, mshta, wscript, cscript, msbuild, installutil, certutil, wmic, cmd, ...) | **Yes** |
| The service itself, debuggers being used by the user (opt-out list), and kernel/minimal processes | **No** |

Mechanism, from earliest to latest:
1. **Child inheritance.** In an injected process the `NtCreateUserProcess` hook forces the child to start suspended, asks the service over the ring to inject, then resumes it. The child is covered **before its first instruction**. Most interactive activity descends from `explorer.exe` and shells, so this catches most of it.
2. **Event-driven.** On the kernel-ETW ProcessStart (latency ≈ the session flush timer, set to 1 s), open the process, check the policy, and inject with `CreateRemoteThread(LoadLibraryW)` or an APC into a suspended thread. **There is a race**: the first ~1 s of a process not covered by (1) is visible only to ETW. The `COVERAGE` record carries `InjectedAfterMs` so the SIEM knows.
3. **Startup sweep.** When the service starts, inject into already-running eligible processes.

There is deliberately **no AppInit_DLLs and no IFEO `VerifierDlls`**. Both are persistence techniques that the SIEM must learn to treat as anomalous; using them ourselves would pollute the baseline and teach the model to accept them.

### 4.3 Sensor → service channel

The service creates an **unnamed** section (a ring buffer, default 4 MiB per process) and an event,
and **duplicates the handles into the target** before the DLL initialises. The DLL receives them through
the injection parameter block. With no name there is nothing to squat and no other process can open it.

The data is **untrusted**: the target process owns the memory and can write anything. The service:
* reads the ring and copies each record out before parsing, so the producer cannot change it mid-parse (no double fetch);
* validates sizes, types and offsets with the same `VarSpan` checks used for driver data;
* stamps the authoritative pid, `CreateTime` and StartKey itself, and never takes them from the record;
* marks every record `SRC_INPROC` (`TGC_EVF_UNTRUSTED`);
* rate-limits per process: a flooding process gets its ring disconnected and a `SENSOR_TAMPER` record.

### 4.4 ETW/sensor reconciliation (detects evasion)

For each injected process, `ProcessTable` checks ETW-observed operations against sensor-observed
calls in a sliding window. Examples: a FileIo Write, TcpIp Connect, remote VirtualAlloc or ThreadStart in another
process with **no corresponding sensor record** within 2 s. A gap means a direct syscall, unhooking,
or a sensor bypass, and is emitted as `SENSOR_TAMPER{kind=HOOK_BYPASS, etwEvent=...}`. That is a
high-value malware marker which a pure-ETW or pure-hook sensor cannot produce.

The sensor also verifies its own trampolines and the first 16 bytes of ~40 sensitive exports
(`ntdll!Nt*`, `EtwEventWrite`, `AmsiScanBuffer`) every 5 s, and reports any change.

---

## 5. Memory scanner (`MemoryScanner`, extends `Snapshotter::Memory`)

Scans are triggered by events (new process at +2 s and +30 s; a `VIRTUAL_ALLOC` with execute or
cross-process allocation; a thread starting in unbacked memory; a `clr.dll`/`System.Management.Automation`
load; any unbacked stack frame), plus a full sweep every 15 min.

| Check | How (all user mode) | Record |
|---|---|---|
| Unbacked executable memory | `VirtualQueryEx`: `MEM_PRIVATE` or non-image `MEM_MAPPED` with any `PAGE_EXECUTE*` | `MEMORY_FINDING{PRIVATE_EXEC}` + first 4 KiB + SHA-256 of the region (≤ 16 MiB) |
| Reflective/manual-mapped PE | `MZ`/`PE\0\0` headers, or wiped headers with a valid section layout, in private memory | `PE_IN_PRIVATE` |
| **Module stomping / inline patches** | `QueryWorkingSetEx`: an **image page that is no longer shared** (copy-on-write happened) in a normally shared DLL means it was modified. Diff those pages against the on-disk image with relocations applied | `MODIFIED_IMAGE_PAGE` + module, RVA, before/after bytes |
| Process hollowing | PEB `ImageBaseAddress` region is not `MEM_IMAGE`, or its mapped file ≠ the process image, or the in-memory PE header ≠ the on-disk one | `HOLLOWED` |
| ETW/AMSI blinding | prologue of `ntdll!EtwEventWrite(Full)`, `NtTraceEvent`, `amsi!AmsiScanBuffer` ≠ on-disk bytes | `PATCHED_FUNCTION` |
| Unbacked threads | thread `Win32StartAddress` (`NtQueryInformationThread`) outside any image | `UNBACKED_THREAD` |
| Sleeping beacons (opt-in) | threads waiting with `DelayExecution`/`UserRequest` whose user stack (`StackWalk64` on a suspended copy taken via `PssCaptureSnapshot`, **never by suspending the live process**) has unbacked frames | `UNBACKED_WAIT` |

`PssCaptureSnapshot` (process snapshotting) is used wherever it fits, so a consistent view is taken
without freezing the target.

---

## 6. Capture policy, volume and the signed-process question

The `BLUEPRINT.md` §3 policy carries over: **Windows-signed processes are not excluded.** The tiers
change meaning slightly in user mode:

| Tier | Events (ETW, logs, snapshots, memory scans) | File re-read content | Packet payload | Injection |
|---|---|---|---|---|
| `FULL` (default for everything until classified, unsigned, third-party, LOLBins) | all | yes | yes | yes (§4.2) |
| `METADATA` (valid Windows-component signature, in System32/SysWOW64/WinSxS/SystemApps, not a LOLBin) | all | no | headers + ClientHello only | no |
| `EXCLUDED` (the collector itself) | lifecycle only | no | no | no |

* Every decision is a `POLICY_DECISION` record. Every process also gets a **`COVERAGE` record** (§8)
  saying which sources actually work for it: ETW yes/no, injected / refused (with reason) / not
  eligible, `InjectedAfterMs`, memory-scannable yes/no. **That way a SIEM baseline never treats
  "no data" as "no activity".**
* `--no-tiering` → everything `FULL`. `--inject-windows` → inject into `METADATA` processes too.

Default budgets (runtime-tunable through a `CONTROL` frame from an authorised client or the registry
`Parameters` key):

| Knob | Default |
|---|---|
| File content per read/write op | 4 KiB (cap 256 KiB) |
| Whole-file hash on modified close | ≤ 256 MiB |
| Re-read I/O budget | 32 MiB/s, 2 000 ops/s |
| Packet snap length / per-flow per-direction payload | 512 B / 256 KiB |
| In-process content per call | 4 KiB (cap 64 KiB) |
| ETW session buffers | 256 KiB × 64–1024, flush timer 1 s |
| Disk spool (no consumer connected) | 2 GiB, oldest dropped and counted |

Expect **10–50 k records/s and 5–40 MB/s** on a busy workstation at these settings. ETW drops
when its buffers fill (it never blocks producers). `EventsLost`/`BuffersLost` per session are reported
in `SENSOR_STATS` every 10 s and surface as sequence gaps, as before.

---

## 7. Secure communication

### 7.1 Consumer pipe (existing; keep it all)

| Control | Status |
|---|---|
| `PIPE_REJECT_REMOTE_CLIENTS` plus a DACL that denies NETWORK, allowing SYSTEM, Administrators and the optional `TheGreatCollector Readers` group | existing |
| `FILE_FLAG_FIRST_PIPE_INSTANCE`: if the name is squatted, refuse to start | existing |
| Token check by impersonating the client after its hello; client pid and image logged | existing |
| Client opens with `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | existing |
| Ephemeral ECDH P-256, with the server identity signed by a **non-exportable ECDSA P-256 machine key** that clients pin (`pipe_identity.pub`). Per-direction AES-256-GCM, AAD = frame header, nonce = dir‖seq, strict +1 sequence | existing, tested (handshake, wrong key, tamper, replay) |
| Bounded per-client queue and a 5 s handshake watchdog | existing |

Additions for the user-mode build:

| Addition | Why |
|---|---|
| Mandatory label `S:(ML;;NWNR;;;HI)` on the pipe | Medium- or low-integrity callers are refused even if the DACL is ever widened by mistake |
| **Client verifies the server process** as well as the key: `GetNamedPipeServerProcessId` → the image path must equal the installed path, the process must run as SYSTEM, and its signer must match. Done *before* sending the hello | A second line of defence against squatting if the pinned key file is ever replaced |
| **Optional consumer allow-list**: the server checks `GetNamedPipeClientProcessId` → client image SHA-256 or signer against `Parameters\AllowedConsumers` | Stops an arbitrary admin tool from reading credential-bearing content by default |
| **Rekey** every 2^24 frames or 60 min (new ECDH exchange in a `CONTROL` frame, same pinned identity) | Limits the impact of a key extracted from a client and keeps AES-GCM usage well inside limits |
| **Encrypted disk spool**: while no consumer is connected, batches are written to `%ProgramData%\TheGreatCollector\spool\` with AES-256-GCM under a DPAPI machine-protected key. The spool directory's DACL is SYSTEM-only. Spooled batches are replayed with their original sequence numbers when a consumer connects | "Too much rather than too little": nothing is lost across consumer restarts |
| **Per-client subscription mask** (the reserved `SubscribeMask` field): a consumer can ask for metadata only, so a low-privilege dashboard never receives content bytes | Least privilege for consumers |

### 7.2 Sensor DLL ↔ service

The channel is an unnamed, handle-duplicated section with a strict untrusted-input parser (§4.3). It
needs no cryptography because nothing else can open it. The data itself is untrusted, and the protocol says so.

### 7.3 Honest limits of a user-mode sensor

A local **administrator** can stop ETW sessions, kill or suspend the service (admins hold
`SeDebugPrivilege`, so a process DACL cannot stop them), unload the sensor DLL, or patch ETW inside
their own process. A driver does not make this impossible either, but it raises the bar. In user mode the defence is **tamper evidence**:

* `TamperMonitor` checks every 5 s that our ETW sessions exist with the right flags and providers (`ControlTrace(QUERY)`, `EnumerateTraceGuidsEx`). It also watches for `logman`/`wevtutil`/`auditpol`/service-control activity aimed at us, and records the `SENSOR_TAMPER` reason.
* A **watchdog pair**: a second minimal service restarts the main one. SCM recovery is set to *restart, restart, restart*. The service also runs with process mitigations on (`ProcessSignaturePolicy` Microsoft-plus-our-signer, `DynamicCode` prohibited, `ImageLoad` no-remote / no-low-label, `StrictHandleCheck`) so that injecting *into the sensor* is hard.
* A **heartbeat** (`SENSOR_STATS` every 10 s, carrying a monotonically increasing boot-scoped counter). The SIEM must alert on a missing heartbeat and on sequence gaps. That is the real tamper alarm.
* **Boot coverage**: an ETW **AutoLogger** (registry-defined, starts before services) writes kernel process/thread/image/file events to `boot.etl` until the service starts, then the service ingests and deletes it. This gives early-boot persistence without a driver.

### 7.4 Off-box and data handling

The same as `BLUEPRINT.md` §4.3: mutual TLS 1.3 forwarding. **The captured content is highly sensitive.**
Re-read file bytes, TLS plaintext from SSPI hooks, AMSI buffers, environment blocks and registry data
**will contain passwords, tokens, cookies and private documents.** Encrypt at rest, restrict SIEM
access, set retention, and deploy only on machines you own or administer, with the authorisation and
user notice your jurisdiction requires. Per-field redaction rules (regex on content, e.g.
`Authorization:` headers, `password=`) should live in the forwarder so the raw sensor stays complete.

---

## 8. Protocol additions (`common/tgc_protocol.h`, additive)

Existing records keep their layout. New header flags occupy unused bits:

```c
#define TGC_EVF_SRC_ETW            0x0100  /* derived from kernel or user ETW                 */
#define TGC_EVF_SRC_INPROC         0x0200  /* from tgcsensor.dll inside the subject process   */
#define TGC_EVF_UNTRUSTED          0x0400  /* producer controlled by the subject (INPROC)     */
#define TGC_EVF_RECONSTRUCTED      0x0800  /* content re-read after the fact, not the I/O buf  */
#define TGC_EVF_SRC_PACKET         0x1000  /* content from packet capture                     */
#define TGC_EVF_SRC_EVENTLOG       0x2000
/* 0x8000 TGC_EVF_FROM_SERVICE already set on every user-mode record */
```

New record types (the `0x2000` range is reserved for the user-mode sensor):

```c
TGC_EV_CONTENT          = 0x2000, /* bytes for an earlier op: RefSequence, FileKey|FlowId,
                                     Offset, OpLength, Method{REREAD,INPROC,PACKET,CLOSE_EXTENT},
                                     LastWriteTime/Usn at capture, Sha256 of captured bytes, Data */
TGC_EV_VIRTUAL_ALLOC    = 0x2001, /* caller pid, target pid, base, size, type, protect(if known) */
TGC_EV_STACK            = 0x2002, /* RefSequence, frames[]{addr, moduleIndex|UNBACKED, rva}      */
TGC_EV_API_CALL         = 0x2003, /* ApiId, args (TLV), ReturnValue, ReturnAddr, stack, content   */
TGC_EV_API_SUMMARY      = 0x2004, /* ApiId, caller module, count, bytes, elided full records     */
TGC_EV_MEMORY_FINDING   = 0x2005, /* Kind, base, size, protect, alloc protect, module, rva,
                                     head bytes, region sha256, before/after bytes for patches   */
TGC_EV_COVERAGE         = 0x2006, /* per process: EtwOk, InjectState+Reason, InjectedAfterMs,
                                     MemScanOk, ProtectionLevel, CigEnabled                       */
TGC_EV_USN              = 0x2007, /* volume, FileRef, ParentRef, Usn, Reason, Attributes, name   */
TGC_EV_EVENTLOG         = 0x2008, /* channel, provider, event id, record id, rendered XML        */
TGC_EV_PERSISTENCE_ITEM = 0x2009, /* kind, location, value, target binary, signer, content hash,
                                     change {ADDED, MODIFIED, REMOVED, PRESENT}                   */
TGC_EV_SENSOR_TAMPER    = 0x200A, /* kind {ETW_SESSION, PROVIDER_DISABLED, HOOK_BYPASS,
                                     HOOK_MODIFIED, RING_FLOOD, SERVICE_ACCESS, AUDIT_POLICY}     */
TGC_EV_PROCESS_DETAIL   = 0x200B, /* token, privileges, env block, mitigations, job, desktop,
                                     hosted services, io counters                                */
TGC_EV_PACKET_META      = 0x200C, /* parsed L7: DNS / HTTP / TLS ClientHello (SNI, ALPN, JA4) /
                                     SMB2 / LDAP / Kerberos, with FlowId + attribution confidence */
```

`TGC_SENSOR_STATS` is extended at its tail (consumers check `Header.Size`) with: ETW events
and buffers lost per session, re-read ops done / skipped (budget, sharing, deleted), packet frames
captured / dropped / unattributed, injected / refused counts, spool bytes, and in-process records rejected
by validation. In user mode the `Driver*` fields are always 0 and `DriverConnected = 0`.

Header extension: `ProcessStartKey` (UINT64) travels in a new optional trailing field of
`PROCESS_CREATE` and `COVERAGE`. Consumers key processes on `(ProcessId, CreateTime)` as before and
may use `StartKey` as a cross-check.

For the SIEM, `TgcClient` maps every record to **OCSF** classes (Process Activity, File Activity,
Network Activity, Registry Key/Value Activity, Module Activity, Memory Activity via
`unmapped`). Raw `TGC_*` fields are kept under `unmapped.tgc` so nothing is lost in the mapping.

---

## 9. Threading and performance

* **ETW callback threads do no I/O.** Callbacks decode, update `ProcessTable`, build records into a
  thread-local buffer, and enqueue work items (re-read, scan, inject, stack resolution) on bounded
  queues. A full queue is a counted drop, never a block. A blocked callback makes ETW drop buffers
  system-wide for our session.
* Pools: re-read (2–4 threads, low I/O priority), PE analysis (2, existing), memory scan (1, idle
  priority), injection (1), ring readers (1 per 32 injected processes, I/O-completion based),
  packet reassembly (1–2).
* Caches: PE analysis by (FileId, LastWriteTime) then SHA-256 (existing). Stack symbolisation by
  (pid, module base). Re-read content by (FileKey, offset, len, Usn).
* The service runs with `PROCESS_MODE_BACKGROUND_BEGIN` for its scan and re-read threads only,
  never for the ETW consumer threads.
* Memory ceiling: 1 GiB working set by default (job object on itself). Over the ceiling, shed
  content work first, then snapshots, never ETW metadata.

---

## 10. Build, deploy, verify

**Build**: no WDK, test signing or driver signing is needed. `build.ps1 -UserMode` builds
`TheGreatCollector.exe` with `TGC_USERMODE_ONLY` (it excludes `driver_link.cpp`), `TgcClient.exe`,
`tgcsensor64.dll` and `tgcsensor32.dll` (x86 for WOW64 targets). Sign all four with the same
Authenticode certificate. The service refuses to inject a sensor DLL whose signature does not match its own signer.

**Install** (`install.ps1 -UserMode`, elevated): copy to `%ProgramFiles%\TheGreatCollector`
(Administrators/SYSTEM-only ACL so the injected DLL cannot be replaced), create the auto-start service and
watchdog, optionally register the boot AutoLogger, optionally set audit policy (`-AuditPolicy`), and
create the readers group (`-ReadersGroup`). Nothing kernel-side is installed, so a bad build can be
removed with `uninstall.ps1` and no reboot.

**Verification plan** (in a VM, with a benign test harness `tgc-selftest.exe` that performs each action
against its *own* child process, so no real malware is needed):

| Test | Expected records |
|---|---|
| Spawn a child with a spoofed parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) | `PROCESS_CREATE` with creator ≠ parent |
| VirtualAllocEx + WriteProcessMemory + CreateRemoteThread into its own suspended child | `VIRTUAL_ALLOC` (cross-process), `API_CALL`s (if injected), `THREAD_CREATE` remote, `MEMORY_FINDING{PRIVATE_EXEC}`, `UNBACKED_THREAD` |
| Same via direct syscall stubs | everything above **minus** the API calls, **plus** `SENSOR_TAMPER{HOOK_BYPASS}` |
| Write 1 MiB of random data, then rename to `.locked` | `FILE_*` + `CONTENT{CLOSE_EXTENT}` with high entropy, `FILE_SETINFO` rename, `USN` |
| HTTPS GET via WinHTTP | `NET_CONNECTION`, `PACKET_META{TLS ClientHello, SNI}`, WinHTTP ETW URL, `API_CALL{DecryptMessage}` plaintext |
| Read through a named pipe | `FILE_IO` metadata, in-process content only, and **no** re-read attempt |
| `logman stop TheGreatCollector-Kernel -ets` | `SENSOR_TAMPER{ETW_SESSION}` and automatic restart of the session |
| Patch its own `AmsiScanBuffer` prologue | `MEMORY_FINDING{PATCHED_FUNCTION}` |
| Kill the service | the heartbeat gap is visible to the consumer, then the watchdog restarts it and the spool replays |

Plus a **24-hour soak** on a normal workstation, measuring CPU (target < 3 % average), working set,
ETW events lost, re-read budget hits and pipe throughput, before any rollout.

---

## 11. Phase 1 status (implemented)

| Piece | Where |
|---|---|
| Kernel ETW system-logger session (process, thread, image, file I/O, registry, TCP/UDP), watchdog restart, loss counters | `service/kernel_etw.*` |
| Cached-schema TDH decoder (fields by name, so it tolerates layout changes between Windows builds) | `service/etw_decoder.*` |
| `IPolicySink`: `Enrichment` drives the tier for either sensor | `service/common.h`, `enrichment.*` |
| Protocol: `TGC_EVF_SRC_*` flags, `TGC_EV_COVERAGE`, `SENSOR_STATS` user-mode tail | `common/tgc_protocol.h` |
| Separate user-mode build (`TGC_USERMODE_ONLY`) with options `--no-file-io --no-registry --no-registry-reads --no-network --no-net-packets` | `TheGreatCollectorUM.vcxproj`, `service/main.cpp` |
| Client: `src:"etw"`, `coverage` records, user-mode stats | `client/tgc_client.cpp` |
| Packaging: `build.ps1 -UserMode` → `dist-usermode\`, `deploy\install-usermode.ps1` | |

How ETW maps onto the driver records:

* `PROCESS_CREATE`: the creator is the ETW header pid. CreateTime, NT image path, integrity and logon id come from opening the process. If it is already gone, the path is taken from the exe's image load.
* `THREAD_CREATE`: `REMOTE` when the header pid is not the owning pid; `INITIAL` for the first thread.
* File records wait for `OperationEnd`, which supplies the status and the bytes transferred. If it never arrives, they are sent after 3 s with `PRE_OPERATION`.
* `FileKey` is the ETW FileObject.
* Registry key paths are rebuilt from KCB events.
* TCP flows are rebuilt from connect/accept/send/recv/disconnect. Connections that existed before the sensor started appear as `ESTABLISHED`.

Deferred from section 2.1 to phase 1b:
* VirtualAlloc events and stack tracing (`VIRTUAL_ALLOC`, `STACK` records);
* `ProcessStartKey` (Kernel-Process provider);
* DirEnum, FSCTL and QueryInfo file operations;
* registry value data (`DATA_UNAVAILABLE` is set on SetValue);
* `HANDLE_OP` (Kernel-Audit-API-Calls is still forwarded raw as `ETW`).

**Verified live** (Windows 10 19045; `deploy\diagnose-usermode.ps1`; 60 s; 32 k records; 205 k ETW events; 0 events or buffers lost; 0 file ops without a status):
* **Processes:** the creator equals the real parent in 5 of 5 cases, with command lines, SIDs and tiers correct.
* **Files:** the self-test file's create/write (22 bytes)/read/rename/delete all appear with correct statuses, dispositions and per-handle totals.
* **TCP:** loopback connect/accept/send/recv/disconnect appear with correct addresses and ports, and 17 bytes each way.
* **Registry:** the self-test SetValue has its full key path and value name.

Fixed after that run:
* the client's own output writes fed back as telemetry (96 % of file writes), so authorised pipe consumers are now totals-only;
* thread-pool threads created by System (pid 4) were wrongly flagged REMOTE;
* unused event types were decoded and counted as decode failures;
* the service log was locked exclusively.

**Verified in the second live run** (231 k ETW events, 0 lost):
* Kernel-Registry resolved **98.8 %** of key paths (91,618 resolved, 1,070 unresolved), up from about 20 %. 5,336 pre-existing keys were named from the handle table in 47 ms.
* UDP send and receive are both reported from the local side.
* The consumer feedback loop is gone: 0 per-write records from `TgcClient.exe`, where there were 9,804.
* System thread-pool threads are no longer flagged REMOTE.
* TCP, file and process self-tests all pass again.

**Verified in the third live run** (559 k ETW events in 60 s, 0 lost, while Windows Update servicing made 133 k registry reads):
* The registry read-back returned the self-test values exactly (`Marker` = "TGC-SELFTEST", `Number` = 0x12345678), marked `RECONSTRUCTED`.
* 60 of the 71 SetValues carry data. 5 values were already gone (`DATA_UNAVAILABLE`), and 6 belong to metadata-tier processes, so they have no content by policy.
* Key paths: 258,923 resolved, 1,225 unresolved (99.5 %).
* The partial-decode log identified every remaining decode failure: the trailing `connid` field of TcpIp/UdpIp events is declared pointer-size but logged as 4 bytes. It is now accepted, which is the last change and is not yet seen live. It was harmless anyway, because every field the sensor uses comes before it.
* Volume note: registry reads were 95 % of records (56 MB/min) during servicing. `--no-registry-reads` cuts that if needed; tune it downstream rather than at the sensor.

**Found in the second run and fixed before the third:**
* `CapturedData` is empty for SetValueKey in a real-time session, so value data is now **read back** from the registry after the event.
  * The record is marked `RECONSTRUCTED`, or `DATA_UNAVAILABLE` if the value is gone or its type has changed.
  * Read-backs are capped at 500 per second.
  * The read-back counts appear in the per-minute registry log line.
* Partial decodes (347 in that run) are now logged once per event type, naming the field and the reason.

**Changes made before the second run:**
* **Registry** now comes from Microsoft-Windows-Kernel-Registry. The classic flag remains as an automatic fallback.
  * Create/open events carry the full base path plus the relative name, and a `KeyObject` that later events refer to.
  * Keys opened before the session are named at start-up from the system handle table (key object address → name).
  * SetValue records now carry the **value data written** (`CapturedData`), and QueryValue records the data returned.
  * The service log reports resolved and unresolved path counts every minute.
  * Before this change, 52 % of registry records had no key path and 29 % only a relative one.
* **UDP receive** records were reversed: the classic UdpIp Recv event describes the datagram (sender first), so it is now normalised to local/remote. TCP was unaffected.
* **Viewer** (`viewer\`, `TgcViewer.exe`): a WinForms app on .NET Framework 4.8, laid out and operated like Wireshark.
  * **Layout:** the record list (No., Time, Process, Source, Destination, Protocol, Length, Info), a details tree and a hex/ASCII bytes pane. Selecting a field highlights its bytes, and clicking a byte selects its field.
  * **Display filters:** `pid == 4 && path contains "temp"`, `dns`, `tls || quic`, `data matches "GET|POST"`, `!registry`. The filter bar turns green or red as you type, keeps a history, completes field names and has saved filters.
  * **Coloring rules:** editable, first match wins.
  * **Dissectors:** DNS, TLS (including the SNI server name) and HTTP. The Protocol column also recognises QUIC, MDNS, LLMNR, NBNS, SSDP and DHCP.
  * **Analysis:** Follow Stream (network flows and file content), Statistics (Record Hierarchy, Conversations, Processes, Process Tree), apply or prepare as filter from any row or field, marks, Go To / linked record (content ↔ operation), and Find (by filter, string or hex).
  * **Live capture:** parsing and filtering run off the UI thread, and the list updates at most twice a second. Auto-scroll is off by default and only follows when you are already at the bottom. Pause freezes the display while collection continues.
  * **Builds:** with the .NET SDK or, without one, with Roslyn.

**Known gaps from that run:**
* **Short-lived processes** (exited within about 1 s) have no integrity level or logon id, and their CreateTime is approximated. Their coverage record says so.
* **Startup snapshots are lost** if no consumer is connected yet: the encrypted spool is phase 2.

## 11b. Phase 2 status (implemented)

| Piece | Where | What it does |
|---|---|---|
| File content | `service/content.*` | After a FILE_READ, reads the same range back (4 KiB). At the last close of a handle that wrote, reads the written ranges (64 KiB per handle) and the **whole-file SHA-256** (≤ 256 MiB). Each result is a `CONTENT` record linked by `RefSequence`, with `RECONSTRUCTED` set and a result code: ok, changed since, gone, sharing, budget, duplicate. Ranges of unchanged files that were already captured are sent as a hash only. It runs on background-priority threads at very low I/O priority within a 32 MiB/s and 2,000 op/s budget. Safety rules as in section 2.2: local volumes only, never pipes, devices or shares, never our own files, and last-access time preserved |
| USN journal | `service/usn.*` | Reads every fixed NTFS volume's change journal (close records by default; `--usn-all` for every record). The position is saved every 10 s, so a restart replays what changed while the service was down. A recreated or wrapped journal produces a `GAP` record |
| Encrypted spool | `service/spool.*`, `pipe_server.cpp` | While no consumer is connected, batches go to AES-256-GCM segments under a DPAPI (SYSTEM) key in a SYSTEM-only directory, capped at 2 GiB with the oldest dropped. The next consumer receives them before live data. This also fixes the "startup snapshots lost" gap |
| Packet capture | `service/packet_capture.*`, `flow_index.h` | Uses `Microsoft-Windows-NDIS-PacketCapture` (in-box) in its own ETW session. Ethernet/IPv4/IPv6/TCP/UDP is parsed in user mode, and frames are attributed through the flow index the TcpIp/UdpIp consumer fills, 1.5 s after arrival. Payload is emitted as `CONTENT` (`PACKET_OUT`/`PACKET_IN`, `ObjectKey` = FlowId), 512 B per packet and 256 KiB per flow direction. Loopback is not visible to NDIS |
| Protocol / tools | `tgc_protocol.h`, client, viewer | `TGC_EV_CONTENT`, `TGC_EV_USN`, and content/USN/spool/packet counters in `SENSOR_STATS`. The viewer adds summaries, a captured-payload column in the Network tab, and alerts on journal gaps |
| Options | `main.cpp` | `--no-file-content --no-packets --no-usn --usn-all --no-spool` |

**Verified without elevation** (`tests\build-tests.ps1`, 22 checks, all pass):
* spool round trip, restart persistence, replay resuming after a lost consumer, and tamper detection;
* content eligibility rules, exact re-read bytes, de-duplication, written range at close, whole-file hash, and "gone" for deleted files.

**First live run of phase 2** (2.15 M ETW events in about 70 s on a very busy machine, 0 lost, 0 decode failures):
* **File content:**
  * The self-test file is exact: written range `TGC-SELFTEST-CONTENT\r\n` at close, matching whole-file SHA-256, read re-read identical, and repeats sent as hash-only duplicates.
  * Overall: 3,319 exact reads, 981 duplicates, 70 written ranges and 79 file hashes.
* **USN:** all 4 NTFS volumes opened. The self-test file's create+extend, rename and delete were recorded.
* **Spool:**
  * 24 start-up batches (snapshot included) reached the first consumer.
  * After a 15 s consumer gap, 91 batches were replayed.
  * The sequence continued 799,429 → 799,438 with no duplicates. The only missing numbers were records buffered in the test client when it was force-killed.
* **Packet capture:** the session ran, but **0 frames** were delivered. Enabling the NDIS provider alone does not start Windows' capture filter on the test machine (native 802.11 Wi-Fi). The next diagnostics run includes a `netsh trace capture=yes` window to test whether that activation step is what is missing.

**Second live run of phase 2:**
* **Packet capture (diagnosed):**
  * The sensor's frame counter stayed at 0 until `netsh trace capture=yes` started. It rose 10 → 114 → 132 during netsh's 12 s window and stopped rising when netsh stopped.
  * So consumption works, and the missing piece is the capture-filter activation netsh performs. The next run compares netsh with the documented `NetEventPacketCapture` CIM route and records the stored settings, so the service can create that session itself.
  * All 132 frames were unparseable as Ethernet. The main adapter is native 802.11 Wi-Fi, so the parser now also handles 802.11 data frames with LLC/SNAP, and logs the first unparseable headers.
* **File content after the fixes:** 3,031 exact reads, 27,999 hash-only duplicates (coalescing and de-duplication working), 116 written ranges, 79 file hashes, and **0 queue drops** (3,819 before). The budget limited 692 requests during heavy load, each recorded as over budget. 442 written files were deleted before they could be read (temporary files).
* **Spool:** the service had run 12 min with no consumer between runs. 383 MB were spooled and all of it was replayed to the next consumer (423 batches). At about 32 MB/min on the test machine, the 2 GiB cap holds roughly an hour without a consumer.
* **USN:** resumed from saved positions on all 4 volumes.

**Fourth live run: phase 2 complete.**
* **Capture activation confirmed:** frames from 1 s after service start, before and after the netsh/NetEvent experiments.
* **Packets:** 384 payload records, 344 attributed (90 %), covering TCP, QUIC/UDP 443, DNS and NetBIOS. The pre-experiment DNS self-test query and response were captured byte-exact and attributed to the DNS Client service.
* **No losses:** 3.78 M ETW events with 0 lost and 0 decode failures (the `connid` fix is confirmed), 0 packet events lost, 0 content-queue drops.
* **Spool:** on the test machine it grows about 60–80 MB/min with no consumer, so a long-running service without a consumer reaches the 2 GiB cap in about 30 min. Stop the service or keep a consumer attached when not collecting.

**Third live run of phase 2 (packet capture end to end):**
* **Activation:** frames flowed while `netsh trace capture=yes` ran, and again while a documented `NetEventPacketCapture` real-time session ran (counter 442 → 693). That session enables the NDIS provider with **all keywords** (level 4, `ENABLE_KEYWORD_0`). Those keywords include the media-type switches (`Ethernet802.3`, `Native802.11`, `VMSwitch`, ...) the capture filter uses to choose what to capture. The sensor had enabled only event 1001's own keyword bits, so it requested no medium. It now enables the provider the same way (built; awaiting confirmation).
* **Parsing and attribution:** with capture active, Wi-Fi data frames parsed into 279 payload records, **277 attributed** to the owning process. The self-test DNS queries and responses (`tgc-selftest-probe2/3.invalid`) were captured byte-exact and attributed to the DNS Client service, and TLS records to the processes owning those connections. The frames that did not parse were 802.11 beacons (management frames, no IP): correctly rejected.
* **Load note:** full frames go through the packet session (truncation to 512 B happens in the sensor). Heavy traffic can lose events there, counted in `PacketEventsLost`, but never in the core session.

**Fixed after the first phase 2 run** (unit-tested; now 31 self-tests pass, including 6 packet-parser checks: Ethernet, 802.11 QoS + SNAP, VLAN + IPv6, ARP and QoS-Null rejected):
* **WOF streams:** all 1,720 "access denied" results were reads of `:WofCompressedData`, Windows' file-compression backing stream, which is not the file the process read. It is now ineligible.
* **Directories:** all 186 "I/O errors" were directories. They are now skipped without a record.
* **Cloud placeholders** (OneDrive files on demand) are detected from their attributes and never opened, because a read would download them. They are reported as `NOT_LOCAL`.
* **Locked files:** byte-range locks are reported as a sharing conflict.
* **Throughput:** 3,819 requests had been dropped with the queue full. Identical queued reads are now coalesced into one read with a duplicate result per reader, and there are 4 workers instead of 2. If a request is still dropped, the original FILE_READ / FILE_CLEANUP record gets `DATA_UNAVAILABLE`, so missing content always has a stated reason.
* Packet capture logs a clear warning when no frames arrive within 30 s.

## 11c. ETW decoding and aggregation (implemented, verified live)

| Piece | Where | What it does |
|---|---|---|
| Handle access | `etw_collector.cpp` | Kernel-Audit-API-Calls 5 OpenProcess, 6 OpenThread, 2 TerminateProcess and 4 SetThreadContext become `HANDLE_OP` records with the target pid/tid, the requested access, the NTSTATUS (new `Status`) and the API (new `Api`). The manifest field really is spelled `TargetThreatId` |
| Scripts | `etw_collector.cpp` | PowerShell 4104 (script block text, part n of m, script id, path) and AMSI 1101 (host app, content name, scan result, sizes, the scanned bytes) become `SCRIPT` records, capped at 64 KiB with `DATA_TRUNCATED` |
| DNS | `etw_collector.cpp`, `aggregator.h` (`DnsCache`) | DNS-Client 3008 is logged in the *requesting* process, so `DNS` records name the app that resolved each domain (query, type, status, answers). Successful answers fill an IP → name cache; `NET_CONNECTION` gains `RemoteHost` (`rhost`) from it |
| Scheduled tasks | `etw_collector.cpp` | TaskScheduler 106/140/141 (registered, updated, deleted) and 129 (task process launched, with its pid) become `TASK` records |
| Aggregation | `aggregator.h`, `kernel_etw.cpp`, `etw_collector.cpp` | Read-type repeats are counted instead of sent. Keys: registry reads (pid, class, status, key, value), handle access (pid, API, target, access, status), DNS (pid, type, status, name) and undecoded ETW events (pid, provider, id). The **first occurrence in each 60 s window is always sent in full**. At the window's end one `AGGREGATE` record per key gives the count of the rest, first/last time and the key fields. Writes, process, file, network and script records are never aggregated. Table capped at 300,000 keys (over the cap, records pass through unaggregated). `--no-aggregate` turns it off |
| Protocol / tools | `tgc_protocol.h`, client, viewer | `TGC_EV_SCRIPT/DNS/TASK/AGGREGATE`; `HANDLE_OP` and `NET_CONNECTION` extended at the end (older readers unaffected); `SENSOR_STATS` adds `EtwDecoded`, `AggregatedSuppressed`, `AggregateRecords`. The viewer adds the protocols PS, AMSI, DNS, TASK, AGG, script-text dissection, coloring rules, and an alert for `OpenProcess(lsass, VM_READ)` and AMSI detections |

**First live attempt: no data from the new build reached the capture.** The service had run for a long time without a consumer, so 2.1 GB (the 2 GiB cap, about 15 min at the test machine's rate) was waiting in the spool. The consumer received the backlog first, and the 2-minute capture ended while it was still replaying data from before the restart. Meanwhile the new build's live batches waited in the client's memory queue, and were **discarded when the client disconnected**. That is a real loss path, now fixed:
* While a consumer replays the spool, new batches keep going to the spool behind the backlog, instead of to its memory queue. The consumer switches to live only once the spool is empty. That check is made under the lock `Publish` holds while spooling, so no batch falls between the two and the stream stays in order.
* `Spool::Drain` no longer holds the spool lock for the whole replay, only between segments. Appends continue during a replay, and the size cap never deletes the segment being read.
* Batches still queued when a consumer disconnects (or the service stops) go back to the spool if no other consumer is attached. The batch whose send failed is kept as well.
* `diagnose-usermode.ps1` shows the backlog size, then waits (with progress) until the service logs `pipe client pid N is now live` before the self-test actions, and does the same after the reconnect test.
* New self-tests: appends during a replay come out in the same replay, after the backlog, in order; `Empty()` before and after. All 33 phase 2 checks pass.

The backlog itself gives a baseline for this build's predecessor, with no aggregation (15 min, 05:47–06:02 UTC): **135 MB/min, 233,000 records/min**. By volume: content 50 % (67 MB/min), network payload 12 %, registry 10 % (53,000 records/min), raw ETW 9 % (26,700/min), file reads 8 %. The next run measures what aggregation removes from the registry and ETW shares.

**Second live run: decoding and aggregation confirmed** (about 3 min of the new build; 5.44 M ETW events, 0 lost, 0 decode failures, 0 pipe drops):
* **Spool replay fix confirmed:** a 1.0 GB backlog replayed in 64 s, then the consumer went live before the self-tests. The 15 s consumer gap (35 batches) came back on reconnect. At each disconnect the one batch in flight was re-spooled.
* **Scripts:** the self-test's child PowerShell produced both a 4104 script block and an AMSI 1101 scan, with the exact marker text and the right pid (AMSI result 1, not detected). In all: 38 script blocks and 49 AMSI scans.
* **DNS → process:** the diagnostics script's own lookups carry its pid (the `.invalid` probes: 9003; `www.msftconnecttest.com`: CNAME chain to Akamai). Lookups are attributed to desktop applications, PowerShell and the individual svchost services, instead of all appearing under the DNS Client service. **Every A query on the test machine returns status 87** while its paired AAAA query returns the addresses (v4-mapped). The viewer now shows 87 as "no answer for this record type", not as a failure.
* **Host names on connections:** 4 of 40 connections carry `rhost`. The rest already existed at start, before any lookup could be seen.
* **Handle access:** 702 records (598 OpenProcess, 99 OpenThread, SetThreadContext and TerminateProcess), 25 of them failed opens. **Gap found and fixed:** the viewer named the target from its process table, which early in a capture (before the snapshot) or in a partial capture may not know it. The lsass alert depended on the same lookup. `HANDLE_OP` now carries `TargetImage`, resolved by the sensor and cached by pid and creation time so a reused pid never inherits a name. Self-tested.
* **Tasks:** 2 (a launch with its task process, and an update).
* **Aggregation:** 870,978 records were folded into 82,475 `AGGREGATE` records: 855,219 registry reads, 10,615 handle opens, 5,103 ETW and 41 DNS. Registry reads alone shrank 7.5× by bytes (222 MB saved in 2.9 min). This window sent 142 MB instead of about 370 MB, **2.6× smaller overall**. explorer.exe alone produced 374,000 suppressed registry reads, mostly shell-extension and class lookups. Half the registry aggregates have a count of 1, and each is slightly larger than the single record it replaces: a small cost (about 5 MB in the window), left as is.

**Verified offline** (`tests\build-tests.ps1`): `etw_decode_selftest.exe` feeds hand-built events with the manifest layouts through the real decoders. It covers each decoder, failure status, the DNS cache (including `::ffff:` mapped answers), and aggregation counts (5 OpenProcess → 1 record; 50 WMI events → 1 raw + an aggregate of 49). All checks pass, as do the 30 phase 2 checks. The viewer was checked against a synthetic capture with every new type: protocols, Info text, the 14 new filter expressions and the coloring rules give the expected results.

## 12. Phasing

1. **P1, ETW backbone.** `KernelEtwCollector` + `ProcessTable` emitting the existing driver record types, `COVERAGE`, `SENSOR_STATS` extensions, and the `TGC_USERMODE_ONLY` build. The existing service, pipe and client run unchanged on top. *Gives everything except content and in-process calls.*
2. **P2, content.** `ContentReconstructor`, `UsnJournalReader`, packet capture with attribution and `PACKET_META`, and the encrypted spool.
3. **P3, in-process sensor.** `tgcsensor.dll` (file, socket, SSPI, memory, dynamic-resolution hooks first), `InjectionManager`, ring channel, and reconciliation.
4. **P4, depth.** `MemoryScanner` checks, `InventoryCollector`, `EventLogCollector`, extra ETW providers, `TamperMonitor` + watchdog, boot AutoLogger, OCSF mapping in `TgcClient`.
5. **Later.** ARM64/ARM64EC sensor, UDP/QUIC payload parsing, and the optional `SSLKEYLOGFILE` integration.
