# TheGreatCollector — Endpoint Telemetry Sensor Blueprint

A Windows kernel + user-mode sensor that continuously records process, file, registry,
network, handle and memory activity, **including the content of reads, writes and TCP
streams**, and streams it over an authenticated, encrypted local pipe. It is built to
feed a SIEM that must learn a *baseline*, so it records everything, not just "known-bad"
markers.

> Design rule: when in doubt, collect it. The only things deliberately reduced are
> content bytes for Windows-signed system binaries. Even that reduction is recorded as
> an event, and every process keeps full metadata.

---

## 1. Architecture

```
 ┌──────────────────────────── KERNEL (TgcDriver.sys, C, WDM minifilter) ─────────────────────────────┐
 │                                                                                                      │
 │  PsSetCreateProcessNotifyRoutineEx ─┐   ObRegisterCallbacks (process/thread handles, self-protect)  │
 │  PsSetCreateThreadNotifyRoutine ────┤   CmRegisterCallbackEx (registry, incl. value data)           │
 │  PsSetLoadImageNotifyRoutine ───────┤   Minifilter: create/read/write/setinfo/cleanup/section       │
 │                                     │               on disk, SMB, named pipes, mailslots            │
 │                                     │   WFP callouts: ALE connect/accept/listen/established,        │
 │                                     │                 TCP stream payload, flow end                  │
 │                                     ▼                                                               │
 │                       bounded non-paged record queue (drops counted, sequence gaps)                 │
 │                                     │  FltCreateCommunicationPort  (SYSTEM-only, 1 client)          │
 └─────────────────────────────────────┼──────────────────────────────────────────────────────────────┘
                                       │ GET_EVENTS (4 MiB batches) / SET_CONFIG / SET_PROCESS_POLICY
 ┌─────────────────────────────────────▼───── USER MODE (TheGreatCollector.exe, C++20, LocalSystem) ───┐
 │  DriverLink ──► raw batches ─────────────────────────────────────────────┐                         │
 │      └────────► Enrichment: SHA-256, Authenticode/catalog, PE imports,    │                         │
 │                 suspicious-API markers, imphash, entropy ──► tier policy ─┼─► BatchingSink          │
 │  Snapshotter: processes, modules, ALL handles (+file names), sockets,     │        │                │
 │               executable memory regions (+head bytes of unbacked code) ──┤        ▼                │
 │  EtwCollector: DNS, PowerShell, AMSI, Kernel-Audit-API-Calls, WMI, ... ───┘   PipeServer            │
 │  SensorStats (10 s heartbeat)                                     \\.\pipe\TheGreatCollector       │
 └──────────────────────────────────────────────────────────────────────────────┬────────────────────┘
                                                    ECDH P-256 + ECDSA server identity + AES-256-GCM
                                                                                 ▼
                                    TgcClient.exe (reference consumer) ──► JSON Lines ──► SIEM shipper
```

### Repository layout

| Path | Language | Purpose |
|---|---|---|
| `common/tgc_protocol.h` | C | **Single source of truth** for every record, command and handshake struct |
| `common/secure_channel.*` | C++ | Pipe handshake + AES-GCM framing (shared by server and clients) |
| `driver/` | C | Kernel sensor: `main.c` entry/config, `queue.c`, `proctrack.c`, `comm.c`, `process.c`, `objcb.c`, `fileflt.c`, `registry.c`, `network.c`, `TgcDriver.inf` |
| `service/` | C++20 | Collector service: driver link, enrichment, PE analysis, snapshots, ETW, pipe server |
| `client/` | C++20 | Reference consumer, emits JSON Lines |
| `build.ps1`, `deploy/` | PowerShell | One-shot build + packaging into `dist\`; test-sign, install and uninstall scripts |

---

## 2. Telemetry catalogue

Every record starts with `TGC_EVENT_HEADER` {Size, Type, Flags, Sequence, Timestamp
(UTC FILETIME), ProcessId, ThreadId}. Correlation keys:

* **Process identity** = `(ProcessId, CreateTime)`. This survives PID reuse, and the driver, snapshots and enrichment all use the same clock.
* **`FileKey`** ties a file's create, reads, writes, setinfo, section and close records together.
* **`FlowId`** ties a TCP flow's establishment, data and end records together.
* **`Sequence`** gaps are drops. The `sensor_stats` heartbeat shows why they happened.

### 2.1 Kernel sensor (cannot be bypassed by user-mode unhooking or direct syscalls)

| Record | Source | Captured | Why it matters (baseline → anomaly) |
|---|---|---|---|
| `PROCESS_CREATE` | Ps notify Ex | image, **command line**, parent, **real creator pid/tid**, user SID, logon LUID, integrity, session, create time, subsystem flag | PPID spoofing (`parent ≠ creator`), odd parent/child pairs, LOLBin arguments |
| `PROCESS_EXIT` | Ps notify Ex | exit status | crash/kill patterns, short-lived droppers |
| `THREAD_CREATE/EXIT` | thread notify | creator pid/tid, **Win32 start address**, `remote`, `initial` flags | CreateRemoteThread / NtCreateThreadEx / RtlCreateUserThread injection, start address outside any module |
| `IMAGE_LOAD` | image notify | path, base, size, CI signature level/type, kernel flag | DLL side-loading, unsigned DLLs, **driver loads (BYOVD)** |
| `HANDLE_OP` | ObRegisterCallbacks | cross-process process/thread handle create/dup with **requested access mask** | `PROCESS_VM_WRITE\|VM_OPERATION\|CREATE_THREAD` → injection prep; `PROCESS_VM_READ` on lsass → credential dumping; `THREAD_SET_CONTEXT` → hijacking |
| `FILE_CREATE` | minifilter | normalized path, access, share, options, disposition, attributes, status, result (created/opened/overwritten), device type; includes **named-pipe server creation** | staging dirs, C2 pipe names, access-denied storms |
| `FILE_READ` | minifilter | offset, requested/transferred length, status, **first N bytes read** | credential/database file reads, exfil staging, SAM/NTDS access |
| `FILE_WRITE` | minifilter | offset, lengths, status, **first N bytes written** | ransomware (entropy of written data), dropper payloads, script drops |
| `FILE_SETINFO` | minifilter | class, **rename/hardlink target**, raw info buffer | rename-encrypt loops, deletes, **timestomping** (FileBasicInformation), truncation |
| `FILE_CLEANUP` | minifilter | per-handle totals: bytes and ops read/written, FO flags, delete-pending | volume baselines even when content is reduced |
| `FILE_SECTION` | minifilter | section sync type and **page protection** | file mapped executable outside the image loader |
| `REGISTRY` | CmRegisterCallbackEx | set value (**type + data**), delete value/key, rename, save/restore/load/replace hive, set security, create/open, **query value + returned data** | Run keys, services, IFEO, COM hijack, Defender/ETW/AMSI tampering, `reg save HKLM\SAM` |
| `NET_CONNECTION` | WFP ALE | connect / accept / listen / established, 5-tuple, process id, **application path** | beaconing, rare destinations, listeners on odd ports |
| `NET_DATA` | WFP stream | TCP payload chunks per direction with stream offset (capped per packet and per flow) | protocol baselines, cleartext C2, TLS ClientHello (SNI, JA3/JA4) |
| `NET_FLOW_END` | WFP flow delete | total bytes sent/received, duration | exfil volume, long-lived channels |

### 2.2 Service sensors

| Record | Captured |
|---|---|
| `IMAGE_ANALYSIS` (once per unique file version) | SHA-256, imphash, size, Authenticode status (embedded **and catalog**), signer, Windows-component EKU, machine, sections, RWX sections, max section entropy, .NET / TLS-callback / overlay / packer-name flags, compile timestamp, **full import list** and **categorised suspicious-API list** |
| `POLICY_DECISION` | the capture tier chosen for a process, and why |
| `SNAP_PROCESS` / `SNAP_MODULE` | the full state at startup and every 15 min: image, command line, SID, integrity, elevation, WOW64, modules |
| `SNAP_HANDLE` | **every open handle on the system**: type, granted access, kernel object address (correlates shared objects across processes), **file/pipe/key/section names**, target pid/tid for process/thread handles |
| `SNAP_SOCKET` | every TCP/UDP endpoint (v4/v6) with owning pid and state |
| `SNAP_MEMREGION` | every executable region: type, protection, allocation protection, mapped file, **first 4 KiB of unbacked executable memory** (shellcode, reflective PE) |
| `ETW` | raw events from DNS-Client, PowerShell (incl. 4104 script blocks), **AMSI (de-obfuscated content)**, Kernel-Audit-API-Calls, WMI-Activity, TaskScheduler, LDAP-Client, .NET loader/JIT |
| `SENSOR_STATS` | driver queued/dropped/bytes dropped/queue depth, pipe drops, clients, driver connected |

### 2.3 "Suspicious Win32 API" coverage, layered

1. **Static capability** from the import table and delay-load table of every executed or loaded image (`pe_analysis.cpp`). There are about 270 APIs in 17 categories: Injection, ProcessAccess, Memory, DynamicResolution, AntiDebug, Evasion, Credential, Spying, Privilege, Persistence, Execution, Network, Crypto, Recon, FileOps, Kernel, Destructive. This is a *marker, not a verdict*: `notepad.exe` imports 17 of them, which is why a baseline is needed.
2. **Kernel-observed behaviour** that those APIs inevitably produce: handle access masks (OpenProcess/OpenThread), remote and initial threads with start addresses (CreateRemoteThread/APC targets), executable section mappings (NtMapViewOfSection), image loads, registry/file writes. Calling syscalls directly cannot hide these.
3. **ETW `Microsoft-Windows-Kernel-Audit-API-Calls`**: kernel-emitted audit of OpenProcess, OpenThread, TerminateProcess, SetContextThread and similar calls, available without PPL.
4. **Snapshot evidence**: unbacked executable memory plus its first bytes, and cross-process handles with their access.
5. **Phase 2 (needs Microsoft approval)**: `Microsoft-Windows-Threat-Intelligence` ETW gives remote `VirtualAllocEx`/`WriteProcessMemory`/`VirtualProtectEx`/`QueueUserAPC`/`SetThreadContext`/`MapViewOfSection` with addresses and sizes. It requires the consumer to run as **PPL-Antimalware**, which needs an **ELAM driver signed by Microsoft** (Microsoft Virus Initiative membership). The schema already has room for it as `TGC_EV_ETW`.
6. **Not chosen for phase 1**: inline user-mode hooking of ntdll in every process. It is fragile (it crashes or breaks protected and JIT processes), trivially bypassed by direct or indirect syscalls, and adds detection surface. If wanted later, deliver the hook DLL through a kernel APC from the image-load callback and treat it as an untrusted, best-effort signal.

---

## 3. Content capture, volume and the "Windows-signed processes" question

### Defaults (all runtime-tunable through `TGC_CMD_SET_CONFIG`)

| Knob | Default | Hard cap |
|---|---|---|
| File read content per operation | 4 KiB | 256 KiB |
| File write content per operation | 4 KiB | 256 KiB |
| SetInformation raw buffer | 1 KiB | 64 KiB |
| Registry value data | 4 KiB | 256 KiB |
| TCP payload per indication | 4 KiB | 256 KiB |
| TCP payload per flow per direction | 256 KiB (service) / 64 KiB (driver default before connect) | unbounded |
| Kernel queue budget (non-paged) | 128 MiB | 1 GiB |
| Snapshot interval | 15 min | — |

Paging I/O (memory-mapped file access and cache-manager flushes) is off by default because the
application-level cached read or write is already captured. Turn it on with
`TGC_EN_FILE_PAGING_IO` to see memory-mapped writes. Registry opens and value queries are **on**
(`TGC_EN_REGISTRY_READS`). They are the noisiest source; switch them off first if volume becomes a problem.

Expect a busy workstation to produce **tens of thousands of records per second and tens of MB/s**
at these settings. The SIEM side should compress (the data compresses very well) and
can sample `NET_DATA` and `FILE_READ` content downstream. Dropping is cheaper downstream than
re-collecting.

### Signed-process policy (decision taken)

**Windows-signed processes are *not* excluded.** Most real intrusions run through Microsoft-signed
binaries (`powershell`, `rundll32`, `regsvr32`, `mshta`, `wmic`, `certutil`, `svchost`-hosted
services, `lsass` as a target), so excluding them would blind both the baseline and detection.
Instead there are three tiers:

| Tier | Gets | Applied to |
|---|---|---|
| `FULL` | every event and content bytes | default for *every* process until classified; third-party, unsigned and invalid-signature binaries; **~75 LOLBins and high-value processes** (`enrichment.cpp`) |
| `METADATA` | every event, **no content bytes** (flag `TGC_EVF_TIER_METADATA` on the record) | binaries with a valid Windows-component signature (Microsoft Windows signer **and** the Windows System Component EKU) that run from System32/SysWOW64/WinSxS/SystemApps and are not on the LOLBin list |
| `EXCLUDED` | lifecycle and image loads only | the collector service itself (prevents feedback loops) |

Each decision is emitted as `POLICY_DECISION`, so the SIEM always knows when content is absent
by policy rather than because of a gap. `--no-tiering` sets everything to `FULL`.

---

## 4. Secure communication

### 4.1 Driver ↔ service (filter communication port `\TheGreatCollectorPort`)

| Control | Where |
|---|---|
| Port DACL: SYSTEM + Administrators only | `comm.c` `FltBuildDefaultSecurityDescriptor` |
| `MaxConnections = 1`: no second (rogue) reader while the service runs | `comm.c` |
| Connect requires magic + protocol version, **LocalSystem token**, and an image path matching `Parameters\AllowedClientImage` | `TgcPortConnect` |
| All user buffers probed and accessed under SEH, sizes clamped, record framing re-validated in user mode | `TgcPortMessage`, `DriverLink::ReaderLoop` |
| **Self-protection**: handles to the service process lose terminate, VM-write, create-thread, suspend, dup and set-info rights | `objcb.c` |
| Service PID is never traced (no feedback loop, no capture of its own pipe traffic) | `proctrack.c` |
| Production: `FilterUnload` returns `STATUS_FLT_DO_NOT_DETACH` so `fltmc unload` cannot blind the sensor | `main.c` (commented) |

### 4.2 Service ↔ consumers (`\\.\pipe\TheGreatCollector`)

| Threat | Mitigation |
|---|---|
| Remote access | `PIPE_REJECT_REMOTE_CLIENTS` plus a DACL deny ACE for NETWORK logons |
| Unauthorised local reader | DACL allows SYSTEM, Administrators and the optional `TheGreatCollector Readers` group. After reading the ClientHello, the server impersonates the client and checks token membership. Every client pid and image is logged |
| Pipe squatting (fake server created first) | `FILE_FLAG_FIRST_PIPE_INSTANCE` (startup fails loudly), and clients **pin the server identity**: the server signs the handshake transcript with a persisted, **non-exportable ECDSA P-256 machine key** whose public half is in `%ProgramData%\TheGreatCollector\pipe_identity.pub` |
| Fake server impersonating the client | the client opens the pipe with `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` |
| Eavesdropping | ephemeral ECDH P-256 per connection (forward secrecy), keys derived as SHA-256(label ‖ Z ‖ transcript hash), separate key per direction |
| Tampering / reordering / replay | AES-256-GCM; the AAD is the frame header; the nonce is direction ‖ 64-bit sequence; the receiver demands sequence = last + 1 |
| Stalled consumer exhausting memory | bounded per-client queue; oldest batches dropped and counted |
| Handshake slow-loris | 5 s handshake watchdog |

**Verified:** the channel passes a test harness covering a normal stream, a wrong pinned key
(rejected with "SERVER IDENTITY CHECK FAILED"), a single flipped ciphertext bit (stream terminated),
and a replayed frame (stream terminated).

**Out of scope:** an attacker who is already SYSTEM or in the kernel. They can read process
memory or unload drivers. The defences against that are tamper *evidence*: heartbeat gaps,
`sensor_stats.driver_connected = 0`, and image-load records of other drivers.

### 4.3 Off-box (next component, not in this repo)

* Forward with **mutual TLS 1.3** (Schannel, client cert in the machine store, non-exportable) or through an existing agent.
* **The captured data is highly sensitive.** File and network content will include credentials, tokens, documents and private messages. Encrypt it at rest in the SIEM, restrict access, set retention, and deploy only on machines you own or administer with appropriate authorisation and notice.

---

## 5. Reliability and performance rules

* **Never block the I/O path on the consumer.** Records are allocated against a byte budget and dropped (and counted) when it is exhausted.
* **IRQL discipline.** Names, contexts and user buffers are touched only at PASSIVE or APC level in pre-operations. Post-operations (which may run at DISPATCH) only map MDLs locked in the pre-op and use data the pre-op prepared.
* **Reads:** fast I/O is refused only while content capture is wanted, so the request is re-issued as an IRP and can be locked.
* **Writes:** captured pre-op from the MDL, or from the user buffer under SEH and only when running in the requestor's context.
* **Network:** inspection-only callouts, never block traffic. Flow contexts are only associated for TCP flows in FULL tier. Filters live in a dynamic WFP session, and the driver subscribes to BFE state if it loads before BFE.
* **Boot visibility:** the driver starts with `SERVICE_SYSTEM_START` and buffers up to the queue budget until the service connects, so early-boot persistence is captured.
* **Process identity:** `(pid, create time)` everywhere. Policy updates carry the create time so a late decision cannot hit a reused PID.
* **Scale-out:** if the single queue spin lock shows up in profiles, move to per-CPU SLISTs merged in the drain.

---

## 6. Build, sign, install

Prerequisites: Visual Studio 2026 with C++, Windows Driver Kit 10.0.26100 (both installed here),
and a test VM. Never develop a driver on your main machine.

**Toolchain gap:** WDK 10.0.26100 only ships MSBuild tasks for VS 2022
(`Microsoft.DriverKit.Build.Tasks.17.0.dll`). Under VS 2026 (MSBuild 18), `TgcDriver.vcxproj`
fails with `MSB4062 ... Tasks.18.0.dll`. Until a WDK with VS 2026 support is installed, build the
driver with `driver\build.cmd`. It calls `cl`/`link` directly against the WDK headers and libs,
with the same flags the WDK uses (`/kernel`, `/INTEGRITYCHECK`, `GsDriverEntry`, native subsystem).

The whole system builds and packages with one command (run from the repo root, no elevation needed):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

It builds the service and client with MSBuild, the driver with `driver\build.cmd`, and stages a
deployable package with the catalog in `dist\`:

| `dist\` | |
|---|---|
| `bin\TheGreatCollector.exe`, `bin\TgcClient.exe` (+ `.pdb`) | collector service, reference consumer |
| `driver\TgcDriver.sys/.pdb/.inf`, `driver\tgcdriver.cat` | kernel sensor package |
| `sign-test.ps1`, `install.ps1`, `uninstall.ps1`, `BLUEPRINT.md` | deployment |

`cmd /c driver\build.cmd debug analyze` builds the driver alone with code analysis.

**Test-sign** on the build machine. This is for development only; production needs an EV
certificate and Microsoft attestation signing through Partner Center. The script creates or reuses
`CN=TheGreatCollector Test` in `CurrentUser\My`, signs the three binaries, regenerates and signs the
catalog, and exports `driver\TgcTest.cer`:

```powershell
powershell -ExecutionPolicy Bypass -File .\dist\sign-test.ps1
```

**Install** on the test VM. Copy `dist\` over, then in an elevated PowerShell:

```powershell
bcdedit /set testsigning on          # once, then reboot
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -TrustTestCert -ReadersGroup
```

`install.ps1` first checks every precondition **without changing anything**:
- it runs elevated, in a VM (`-AllowPhysicalMachine` to override);
- the driver's signer matches `TgcTest.cer`;
- test signing is *active in the running boot*. It reads the kernel's boot options, because `bcdedit` only shows what applies after the next reboot. It names the cause when it isn't: reboot pending, Secure Boot on, or test signing off;
- the certificate is trusted, or `-TrustTestCert` was given.

Then it copies the binaries to `%ProgramFiles%\TheGreatCollector`, installs the driver from its INF,
sets `AllowedClientImage` and loads the filter. It creates the `TheGreatCollector` service
(restart-on-failure) and prints status. On a load failure it also prints the CodeIntegrity reason.

**Nothing auto-starts by default.** The driver and service are demand-start, so a crashing
driver is gone after a reboot. A Windows service's dependencies start before it, so an auto-start
service would pull the driver in at every boot anyway. Once the sensor has survived Driver Verifier and
a stress run, `-BootStart` makes the driver system-start (early-boot visibility) and the
service automatic. `uninstall.ps1 [-RemoveData] [-UntrustTestCert]` reverses everything.

Error `0x80070241` / CodeIntegrity event 3004 on `fltmc load` means the signature was rejected.
For a test-signed build that is almost always test signing not active (not enabled, or not
rebooted since `bcdedit /set testsigning on`).

**Consume:**

```powershell
& "$env:ProgramFiles\TheGreatCollector\TgcClient.exe" | Out-File -Encoding utf8 C:\telemetry.jsonl
```

Development without the service wrapper: `TheGreatCollector.exe --console` (elevated). Useful
flags: `--no-tiering`, `--no-handles`, `--no-memory`, `--all-memory`, `--no-etw`,
`--snapshot-minutes N`. `TgcClient.exe --stats` prints per-type counts instead of JSON.
`collector.log` lives in `%ProgramData%\TheGreatCollector\`.

Driver configuration lives in `HKLM\SYSTEM\CurrentControlSet\Services\TgcDriver\Parameters`:
`EnableMask`, `MaxQueueMB`, `AllowedClientImage`. The service overrides the capture sizes at connect.

---

## 7. Status and roadmap

### Verified on the development machine

* The service and client compile clean at `/W4` (MSVC v145, C++20), both standalone and through the `.vcxproj` files.
* Secure-channel tests pass: handshake, wrong key, tamper and replay.
* PE analysis works on real binaries. Catalog-signed `notepad.exe` and embedded-signed `ntoskrnl.exe` are correctly identified as Windows components, and imports, imphash, entropy and the suspicious-API list are produced. Record framing (8-byte alignment, sizes) is checked.
* **The driver compiles and links** against WDK 10.0.26100 in Debug and Release with `/W4 /WX`: zero warnings. **Code analysis** (`/analyze`, SAL and driver rules) reports zero findings. C6320 (`EXCEPTION_EXECUTE_HANDLER` around buffer probes) is suppressed on purpose, and two analyzer false positives are suppressed inline with justification. The binary is x64 with the native subsystem, has *Check integrity* (required by `ObRegisterCallbacks`/`PsSetCreateProcessNotifyRoutineEx`) and is NX-compatible. All 106 imports resolve from `ntoskrnl.exe`, `FLTMGR.SYS` and `fwpkclnt.sys`.
* `build.ps1` builds all three components with **zero warnings**, generates a clean catalog, and stages `dist\`. Smoke tests pass: the service refuses to run outside the SCM; `--console` without elevation fails cleanly ("identity key open/create failed"); the client reports a missing key (exit 2) and a missing server (exit 3). All deployment scripts parse cleanly. `sign-test.ps1`, `install.ps1` and `uninstall.ps1` have not been executed: they need a test VM or admin rights.
* First-compile fixes applied: a missing `ZwQueryInformationThread` prototype (absent from the 26100 km headers), a redundant `PsGetProcessExitStatus` prototype removed, `_Use_decl_annotations_` on annotated definitions, the `EX_CALLBACK_FUNCTION` role declaration, and a pointer typedef.

### Not yet verified

* **The driver has never been loaded.** Next steps on a VM: install, then Driver Verifier (`verifier /standard /driver TgcDriver.sys`) with a kernel debugger attached, then a stress run (file-copy storms, browser use, `iperf`, process-creation loops) and `fltmc instances` to confirm attachment to every volume plus NPFS/MSFS.
* The full service has not been run end to end. It needs elevation and the driver. Snapshots and ETW are written to documented APIs but have not been exercised here.
* The `TgcDriver.vcxproj` build path is blocked by the toolchain gap in section 6. The project file itself loads fine.

### Phase 2 backlog (priority order)

1. **UDP payload** (DNS, QUIC, custom C2): `DATAGRAM_DATA` layer with the same flow-context association.
2. **Directory enumeration** (`IRP_MJ_DIRECTORY_CONTROL`) and **FSCTLs** (`IRP_MJ_FILE_SYSTEM_CONTROL`: VSS, USN, reparse points). These are ransomware and recon markers.
3. **Whole-file evidence on close**: when `FO_FILE_MODIFIED` is set on cleanup, queue the file for SHA-256 and optional copy to an evidence store, capped by size.
4. **TLS plaintext**: SSPI `EncryptMessage`/`DecryptMessage` instrumentation, or use the existing ClientHello bytes for SNI and JA4 downstream.
5. **PPL plus ELAM**, then subscribe to Threat-Intelligence ETW (section 2.3).
6. **Tamper evidence**: periodically verify that the driver's callbacks are still registered and alert on unload attempts. Add a decoded-ETW option (TDH) for providers whose manifests the SIEM lacks.
7. **Per-CPU queues** and a spool-to-disk mode for when no consumer is connected.
