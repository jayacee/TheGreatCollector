// kernel_etw.cpp - see kernel_etw.h.
//
// Field names below are the TDH property names of the classic kernel MOF classes
// (Process_TypeGroup1, Thread_TypeGroup1, Image_Load, FileIo_*, Registry_TypeGroup1,
// TcpIp_TypeGroup*, UdpIp_TypeGroup*). They are looked up by name, so a Windows build that
// adds or reorders fields keeps working; a missing field reads as 0 / empty.
#include "kernel_etw.h"
#include "enrichment.h"
#include "snapshot.h"
#include <evntrace.h>

#pragma comment(lib, "advapi32.lib")

namespace tgc {
namespace {

constexpr wchar_t kSessionName[] = L"TheGreatCollector-Kernel";

constexpr GUID kProcessGuid  = { 0x3d6fa8d0, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
constexpr GUID kThreadGuid   = { 0x3d6fa8d1, 0xfe05, 0x11d0, { 0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c } };
constexpr GUID kImageGuid    = { 0x2cb15d1d, 0x5fc1, 0x11d2, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18 } };
constexpr GUID kFileIoGuid   = { 0x90cbdc39, 0x4a3e, 0x11d1, { 0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3 } };
constexpr GUID kRegistryGuid = { 0xae53722e, 0xc863, 0x11d2, { 0x86, 0x59, 0x00, 0xc0, 0x4f, 0xa3, 0x21, 0xa1 } };
constexpr GUID kTcpIpGuid    = { 0x9a280ac0, 0xc8e0, 0x11d1, { 0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2 } };
constexpr GUID kUdpIpGuid    = { 0xbf3a50c5, 0xa9c9, 0x4988, { 0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80 } };
// Microsoft-Windows-Kernel-Registry: full base paths on create/open, key objects, and the value
// data written or read (CapturedData). Preferred over the classic registry flag, whose KCB names
// for keys opened before the session are only reported at session end.
constexpr GUID kKernelRegistryGuid = { 0x70eb4f03, 0xc1de, 0x4f73, { 0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd } };

constexpr uint32_t kInvalidPid = 0xFFFFFFFFu;
constexpr int64_t kSecond = 10'000'000;              // FILETIME units
constexpr size_t kFlushBytes = 256 * 1024;
constexpr size_t kMaxPending = 200'000;
constexpr size_t kMaxFiles = 500'000;
constexpr size_t kMaxFlows = 200'000;

// winioctl.h device types (not pulled in by WIN32_LEAN_AND_MEAN)
constexpr uint32_t kDevDiskFs = 0x08, kDevMailslot = 0x0c, kDevNamedPipe = 0x11, kDevNetwork = 0x12, kDevNetworkFs = 0x14;

// REG_NOTIFY_CLASS values, matching what the driver emits for the same operation (wdm.h).
constexpr uint32_t kRegPreDeleteKey = 0, kRegPreSetValueKey = 1, kRegPreDeleteValueKey = 2, kRegPreSetInformationKey = 3,
    kRegPreEnumerateKey = 5, kRegPreEnumerateValueKey = 6, kRegPreQueryKey = 7, kRegPreQueryMultipleValueKey = 9,
    kRegPostQueryValueKey = 23, kRegPostCreateKeyEx = 27, kRegPostOpenKeyEx = 29, kRegPreFlushKey = 30,
    kRegPreQueryKeySecurity = 36, kRegPreSetKeySecurity = 38;

} // namespace

namespace {

constexpr uint32_t kRegRereadsPerSecond = 500;
constexpr uint32_t kRegCaptureBytes = 4096;          // same default as the driver's RegistryCaptureBytes

bool StartsWithI2(std::wstring_view s, std::wstring_view prefix) {
    return s.size() >= prefix.size() && _wcsnicmp(s.data(), prefix.data(), prefix.size()) == 0;
}

// Reads a value by its kernel path (\REGISTRY\MACHINE\... or \REGISTRY\USER\...). The path is the
// real one (already includes WOW6432Node when relevant), so WOW64 redirection is disabled.
bool ReadRegistryValue(const std::wstring& ntPath, const std::wstring& value, std::vector<uint8_t>& out,
                       DWORD& type, bool& truncated) {
    HKEY root;
    size_t skip;
    if (StartsWithI2(ntPath, L"\\REGISTRY\\MACHINE\\")) { root = HKEY_LOCAL_MACHINE; skip = 18; }
    else if (StartsWithI2(ntPath, L"\\REGISTRY\\USER\\")) { root = HKEY_USERS; skip = 15; }
    else return false;
    HKEY k;
    if (RegOpenKeyExW(root, ntPath.c_str() + skip, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return false;
    const wchar_t* name = value.empty() ? nullptr : value.c_str();
    DWORD n = kRegCaptureBytes;
    out.resize(n);
    LSTATUS st = RegQueryValueExW(k, name, nullptr, &type, out.data(), &n);
    truncated = false;
    if (st == ERROR_MORE_DATA && n <= (1u << 20)) {      // large value: fetch it, keep the first 4 KiB
        out.resize(n);
        st = RegQueryValueExW(k, name, nullptr, &type, out.data(), &n);
        if (st == ERROR_SUCCESS && n > kRegCaptureBytes) { n = kRegCaptureBytes; truncated = true; }
    }
    RegCloseKey(k);
    if (st != ERROR_SUCCESS) return false;
    out.resize(n);
    return true;
}

} // namespace

struct ProcessFacts {
    int64_t createTime = 0;
    std::wstring ntPath;
    uint32_t integrityRid = 0;
    uint64_t authId = 0;
    bool memScan = false;
    uint32_t protection = TGC_PROTECTION_UNKNOWN;
    uint32_t mitigations = 0;
    bool opened = false;
};

namespace {

bool StartsWithI(std::wstring_view s, std::wstring_view prefix) {
    return s.size() >= prefix.size() && _wcsnicmp(s.data(), prefix.data(), prefix.size()) == 0;
}

uint32_t DeviceTypeForPath(std::wstring_view p) {
    if (StartsWithI(p, L"\\Device\\NamedPipe")) return kDevNamedPipe;
    if (StartsWithI(p, L"\\Device\\Mailslot")) return kDevMailslot;
    if (StartsWithI(p, L"\\Device\\Afd")) return kDevNetwork;
    if (StartsWithI(p, L"\\Device\\Mup") || StartsWithI(p, L"\\Device\\LanmanRedirector") ||
        StartsWithI(p, L"\\Device\\WebDavRedirector")) return kDevNetworkFs;
    return kDevDiskFs;
}

// Everything the driver read from the EPROCESS that user mode can still ask for.
ProcessFacts InspectProcess(uint32_t pid) {
    ProcessFacts f;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return f;
    f.opened = true;
    FILETIME c, e, k, u;
    if (GetProcessTimes(h, &c, &e, &k, &u)) f.createTime = (int64_t)(((uint64_t)c.dwHighDateTime << 32) | c.dwLowDateTime);

    wchar_t path[1024];
    DWORD n = (DWORD)std::size(path);
    if (QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, path, &n)) f.ntPath.assign(path, n);

    HANDLE tok;
    if (OpenProcessToken(h, TOKEN_QUERY, &tok)) {
        uint8_t buf[256];
        DWORD len = 0;
        if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &len)) {
            PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buf)->Label.Sid;
            UCHAR cnt = *GetSidSubAuthorityCount(sid);
            if (cnt) f.integrityRid = *GetSidSubAuthority(sid, cnt - 1);
        }
        TOKEN_STATISTICS ts{};
        if (GetTokenInformation(tok, TokenStatistics, &ts, sizeof(ts), &len))
            f.authId = ((uint64_t)(uint32_t)ts.AuthenticationId.HighPart << 32) | ts.AuthenticationId.LowPart;
        CloseHandle(tok);
    }

    PROCESS_PROTECTION_LEVEL_INFORMATION prot{};
    if (GetProcessInformation(h, ProcessProtectionLevelInfo, &prot, sizeof(prot))) f.protection = prot.ProtectionLevel;

    // Memory scanning (phase 4) needs VM_READ; protected processes refuse it.
    HANDLE hq = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    f.memScan = hq != nullptr;
    HANDLE hm = hq ? hq : h;
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sig{};
    if (GetProcessMitigationPolicy(hm, ProcessSignaturePolicy, &sig, sizeof(sig)) && sig.MicrosoftSignedOnly) f.mitigations |= TGC_MIT_CIG;
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyn{};
    if (GetProcessMitigationPolicy(hm, ProcessDynamicCodePolicy, &dyn, sizeof(dyn)) && dyn.ProhibitDynamicCode) f.mitigations |= TGC_MIT_ACG;
    if (hq) CloseHandle(hq);
    CloseHandle(h);
    return f;
}

} // namespace

// ================================================================================ session

bool KernelEtwCollector::OpenSession(std::wstring& err) {
    props_.assign(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName), 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_.data());
    bool classicRegistry = false;                               // only if the Kernel-Registry provider fails
    auto reset = [&] {
        memset(props_.data(), 0, props_.size());
        p->Wnode.BufferSize = (ULONG)props_.size();
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 2;                                 // system time (FILETIME), same as snapshots
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p->EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_THREAD | EVENT_TRACE_FLAG_IMAGE_LOAD;
        if (opt_.fileIo)
            p->EnableFlags |= EVENT_TRACE_FLAG_FILE_IO | EVENT_TRACE_FLAG_FILE_IO_INIT |
                              EVENT_TRACE_FLAG_DISK_IO | EVENT_TRACE_FLAG_DISK_FILE_IO;   // DISK_FILE_IO (names) needs DISK_IO
        if (classicRegistry) p->EnableFlags |= EVENT_TRACE_FLAG_REGISTRY;
        if (opt_.network) p->EnableFlags |= EVENT_TRACE_FLAG_NETWORK_TCPIP;
        p->BufferSize = 512;                                        // KB
        p->MinimumBuffers = 64;
        p->MaximumBuffers = 1024;
        p->FlushTimer = 1;                                          // seconds: bounds delivery latency
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    };

    reset();
    TRACEHANDLE session = 0;
    ULONG st = StartTraceW(&session, kSessionName, p);
    if (st == ERROR_ALREADY_EXISTS) {                               // left over by a crashed instance
        reset();
        ControlTraceW(0, kSessionName, p, EVENT_TRACE_CONTROL_STOP);
        reset();
        st = StartTraceW(&session, kSessionName, p);
    }
    if (st != ERROR_SUCCESS) {
        err = L"kernel StartTrace failed " + std::to_wstring(st) +
              (st == ERROR_ACCESS_DENIED ? L" (needs elevation / SeSystemProfilePrivilege)" : L"");
        return false;
    }
    session_ = session;

    kernelRegistry_ = false;
    if (opt_.registry) {
        ULONG e = EnableTraceEx2(session_, &kKernelRegistryGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
                                 0xFFFF /* every operation keyword */, 0, 0, nullptr);
        if (e == ERROR_SUCCESS) {
            kernelRegistry_ = true;
        } else {
            Log(L"Kernel-Registry provider unavailable (%lu): falling back to classic registry events", e);
            classicRegistry = true;
            reset();
            ControlTraceW(session_, nullptr, p, EVENT_TRACE_CONTROL_UPDATE);
        }
    }

    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(kSessionName);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = &KernelEtwCollector::EventThunk;
    lf.BufferCallback = &KernelEtwCollector::BufferThunk;
    lf.Context = this;
    TRACEHANDLE trace = OpenTraceW(&lf);
    if (trace == INVALID_PROCESSTRACE_HANDLE) {
        err = L"kernel OpenTrace failed " + std::to_wstring(GetLastError());
        reset();
        ControlTraceW(session_, nullptr, p, EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
        return false;
    }
    trace_ = trace;
    consumer_ = std::thread([trace] { TRACEHANDLE t = trace; ProcessTrace(&t, 1, nullptr, nullptr); });
    running_ = true;
    return true;
}

bool KernelEtwCollector::Start(std::wstring& err) {
    std::lock_guard lk(lifecycleMu_);
    if (running_) return true;
    procs_[selfPid_].tier = TGC_TIER_EXCLUDED;          // never trace ourselves (feedback loop)
    if (opt_.registry) {
        // Keys opened before the session have no create/open event: name them from the handle table.
        ULONGLONG t0 = GetTickCount64();
        size_t n = CollectKeyObjectNames(keyObjs_, 5000);
        Log(L"registry: named %zu open key objects from the handle table in %llu ms", n, GetTickCount64() - t0);
    }
    if (!OpenSession(err)) return false;
    Log(L"kernel ETW session started (process thread image%s%s%s)", opt_.fileIo ? L" file" : L"",
        !opt_.registry ? L"" : kernelRegistry_ ? L" registry[Kernel-Registry]" : L" registry[classic]",
        opt_.network ? L" tcpip" : L"");
    return true;
}

void KernelEtwCollector::Stop() {
    std::lock_guard lk(lifecycleMu_);
    if (session_) {
        std::vector<uint8_t> buf(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName), 0);
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        p->Wnode.BufferSize = (ULONG)buf.size();
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(session_, nullptr, p, EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
    }
    if (trace_ != INVALID_PROCESSTRACE_HANDLE) { CloseTrace(trace_); trace_ = INVALID_PROCESSTRACE_HANDLE; }
    if (consumer_.joinable()) consumer_.join();
    running_ = false;
    if (agg_) agg_->MaybeFlush(NowFileTime(), out_, true);
    Flush();                                             // consumer thread is gone: safe to touch out_
}

void KernelEtwCollector::Watchdog(TGC_SENSOR_STATS* s) {
    std::vector<uint8_t> buf(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName) * 2, 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
    p->Wnode.BufferSize = (ULONG)buf.size();
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    ULONG st = ControlTraceW(0, kSessionName, p, EVENT_TRACE_CONTROL_QUERY);
    bool alive = st == ERROR_SUCCESS;
    if (s) {
        s->SensorMode = TGC_MODE_USERMODE;
        s->EtwSessionRunning = alive ? 1 : 0;
        if (alive) {
            s->EtwEventsLost = p->EventsLost;
            s->EtwBuffersLost = (uint64_t)p->RealTimeBuffersLost + p->LogBuffersLost;
        }
        s->EtwEventsProcessed = eventsProcessed_;
        s->EtwRecordsEmitted = recordsEmitted_;
        s->EtwDecodeFailures = decodeFailures_;
        s->EtwOpsWithoutStatus = opsWithoutStatus_;
        s->EtwSessionRestarts = sessionRestarts_;
    }
    if (!alive && running_) {
        // Someone ran "logman stop" / ControlTrace on us, or the session died. Tamper evidence:
        // the gap is visible as EtwSessionRunning=0 + a restart count in SENSOR_STATS.
        Log(L"WARNING: kernel ETW session is gone (query %lu) - restarting", st);
        sessionRestarts_++;
        Stop();
        std::wstring err;
        if (!Start(err)) Log(L"kernel ETW restart failed: %s", err.c_str());
    }
}

bool KernelEtwCollector::SetProcessPolicy(uint32_t pid, int64_t createTime, uint32_t tier) {
    std::lock_guard lk(policyMu_);
    policyQ_.push_back({ pid, createTime, tier, -1 });
    return true;
}

void KernelEtwCollector::SetConsumer(uint32_t pid, bool active) {
    std::lock_guard lk(policyMu_);
    policyQ_.push_back({ pid, 0, 0, active ? 1 : 0 });
}

// ================================================================================ dispatch

void WINAPI KernelEtwCollector::EventThunk(PEVENT_RECORD rec) {
    static_cast<KernelEtwCollector*>(rec->UserContext)->OnEvent(rec);
}

ULONG WINAPI KernelEtwCollector::BufferThunk(PEVENT_TRACE_LOGFILEW lf) {
    static_cast<KernelEtwCollector*>(lf->Context)->OnBuffer();
    return TRUE;
}

void KernelEtwCollector::OnBuffer() {
    std::vector<PolicyUpdate> q;
    { std::lock_guard lk(policyMu_); q.swap(policyQ_); }
    for (const auto& u : q) {
        if (u.consumer >= 0) {
            auto pit = procs_.find(u.pid);
            const int64_t ct = pit != procs_.end() ? pit->second.createTime : 0;
            if (u.consumer) consumers_[u.pid] = ct;
            else consumers_.erase(u.pid);
            std::wstring reason = u.consumer
                ? L"authorized telemetry consumer: per-operation file read/write records suppressed (feedback loop); totals remain in file_close"
                : L"telemetry consumer disconnected: per-operation file records resumed";
            RecordBuilder b(out_);
            auto* e = b.Begin<TGC_POLICY_DECISION>(TGC_EV_POLICY_DECISION, u.pid);
            e->H.Flags |= TGC_EVF_SRC_ETW;
            e->Tier = pit != procs_.end() ? pit->second.tier : (uint32_t)TGC_TIER_FULL;
            e->CreateTime = ct;
            b.VarW(TGC_OFS(TGC_POLICY_DECISION, Reason), reason);
            b.End();
            recordsEmitted_++;
            continue;
        }
        auto it = procs_.find(u.pid);
        if (it == procs_.end() || u.pid == selfPid_) continue;
        if (u.createTime && it->second.createTime && u.createTime != it->second.createTime) continue;   // PID reused
        it->second.tier = u.tier;
    }
    decodeFailures_ = decoder_.Failures();
    Flush();
}

void KernelEtwCollector::Flush() {
    if (out_.empty()) return;
    sink_.Append(out_);
    out_.clear();
}

void KernelEtwCollector::OnEvent(const EVENT_RECORD* rec) {
    eventsProcessed_++;
    const GUID& g = rec->EventHeader.ProviderId;
    enum { P, T, I, F, R, KR, TCP, UDP, NONE } kind = NONE;
    if (IsEqualGUID(g, kProcessGuid)) kind = P;
    else if (IsEqualGUID(g, kThreadGuid)) kind = T;
    else if (IsEqualGUID(g, kImageGuid)) kind = I;
    else if (IsEqualGUID(g, kFileIoGuid)) kind = F;
    else if (IsEqualGUID(g, kRegistryGuid)) kind = R;
    else if (IsEqualGUID(g, kKernelRegistryGuid)) kind = KR;
    else if (IsEqualGUID(g, kTcpIpGuid)) kind = TCP;
    else if (IsEqualGUID(g, kUdpIpGuid)) kind = UDP;
    if (kind == NONE) return;                            // DiskIo, trace header, ... (not used)

    // Skip event types we do not consume before paying for a decode (some, like FileIo
    // opcodes 82-86, have no TDH schema at all and would count as decode failures).
    const uint8_t op = rec->EventHeader.EventDescriptor.Opcode;
    bool handled = false;
    switch (kind) {
    case P: case T: handled = op >= 1 && op <= 3; break;
    case I: handled = op == 10; break;
    case F: handled = op == 0 || op == 32 || op == 35 || op == 36 || (op >= 64 && op <= 71) || op == 76; break;
    case R: handled = (op >= 10 && op <= 25) || op == 28 || op == 29; break;
    case KR: handled = rec->EventHeader.EventDescriptor.Id >= 1 && rec->EventHeader.EventDescriptor.Id <= 15; break;
    case TCP: handled = (op >= 10 && op <= 13) || op == 15 || (op >= 26 && op <= 29) || op == 31; break;
    case UDP: handled = op == 10 || op == 11 || op == 26 || op == 27; break;
    default: break;
    }
    if (!handled) return;

    EtwEvent ev;
    if (!decoder_.Decode(rec, ev)) return;
    switch (kind) {
    case P: OnProcess(ev); break;
    case T: OnThread(ev); break;
    case I: OnImage(ev); break;
    case F: OnFileIo(ev); break;
    case R: OnRegistry(ev); break;
    case KR: OnKernelRegistry(ev); break;
    case TCP: OnTcp(ev, false); break;
    case UDP: OnTcp(ev, true); break;
    default: break;
    }
    int64_t now = rec->EventHeader.TimeStamp.QuadPart;
    if (now - lastSweep_ > kSecond) Sweep(now);
    if (out_.size() >= kFlushBytes) Flush();
}

uint32_t KernelEtwCollector::PidForThread(uint32_t tid, uint32_t headerPid) const {
    auto it = threads_.find(tid);
    if (it != threads_.end()) return it->second;
    return headerPid == kInvalidPid ? 0 : headerPid;
}

bool KernelEtwCollector::Wanted(uint32_t pid) const {
    if (pid == selfPid_) return false;
    auto it = procs_.find(pid);
    return it == procs_.end() || it->second.tier != TGC_TIER_EXCLUDED;
}

uint16_t KernelEtwCollector::FlagsFor(uint32_t pid) const {
    uint16_t f = TGC_EVF_SRC_ETW;
    auto it = procs_.find(pid);
    if (it != procs_.end() && it->second.tier == TGC_TIER_METADATA) f |= TGC_EVF_TIER_METADATA;
    return f;
}

bool KernelEtwCollector::AdmitRegistryRead(uint32_t pid, uint32_t cls, int32_t status, const std::wstring& key,
                                           const std::wstring& value, int64_t ts) {
    if (!agg_) return true;
    AggInfo a;
    a.pid = pid; a.recordType = TGC_EV_REGISTRY; a.operation = cls; a.status = status; a.key = key; a.name = value;
    std::wstring k = L"R|" + std::to_wstring(pid) + L"|" + std::to_wstring(cls) + L"|" + std::to_wstring(status) + L"|" + key + L"|" + value;
    return agg_->Admit(k, ts, a);
}

void KernelEtwCollector::Sweep(int64_t now) {
    lastSweep_ = now;
    if (agg_) agg_->MaybeFlush(now, out_);              // closes the 60 s aggregation window when due
    // File ops whose OperationEnd never came (lost buffer, or it was delivered first from another CPU).
    for (auto it = pending_.begin(); it != pending_.end();) {
        if (now - it->second.ts > 3 * kSecond) { CompleteOp(it->second, false, 0, 0); it = pending_.erase(it); }
        else ++it;
    }
    for (auto it = procs_.begin(); it != procs_.end();) {
        if (it->second.exited && now - it->second.exitTs > 60 * kSecond) it = procs_.erase(it);
        else ++it;
    }
    if (files_.size() > kMaxFiles) { Log(L"kernel ETW: file-object table overflow, reset"); files_.clear(); }
    if (fileNames_.size() > kMaxFiles) fileNames_.clear();
    if (flows_.size() > kMaxFlows) { Log(L"kernel ETW: flow table overflow, reset"); flows_.clear(); }
    if (keyObjs_.size() > 2 * kMaxFiles) { Log(L"kernel ETW: key-object table overflow, reset"); keyObjs_.clear(); }
    if (now - lastRegLog_ > 60 * kSecond && (regResolved_ || regUnresolved_)) {
        lastRegLog_ = now;
        Log(L"registry key paths: %llu resolved, %llu unresolved, %zu key objects tracked; "
            L"SetValue data re-read: %llu ok, %llu gone/changed, %llu over budget",
            regResolved_, regUnresolved_, keyObjs_.size(), regRereadOk_, regRereadFailed_, regRereadSkipped_);
    }
}

// ================================================================================ process / thread / image

void KernelEtwCollector::EmitCoverage(uint32_t pid, const Proc& p, int64_t ts, const ProcessFacts& f, const std::wstring& extraNote) {
    std::wstring notes;
    if (pid == selfPid_) notes = L"collector itself: lifecycle and image events only. ";
    if (!f.opened) notes += L"process could not be opened (exited or access denied). ";
    else if (!f.memScan) notes += L"no VM_READ access (protected process): memory scanning impossible. ";
    if (!content_) notes += L"file content capture is off. ";
    if (!flowIndex_) notes += L"packet capture is off: no network payload. ";
    notes += L"content is read back after the fact (file) or from NDIS capture (network), and stops if a policy "
             L"decision makes this process metadata-only. In-process sensor: not yet implemented (phase 3).";
    if (!extraNote.empty()) notes += L" " + extraNote;

    RecordBuilder b(out_);
    auto* c = b.Begin<TGC_COVERAGE>(TGC_EV_COVERAGE, pid, 0, ts);
    c->H.Flags |= TGC_EVF_SRC_ETW;
    c->CreateTime = p.createTime;
    c->Sources = TGC_COV_KERNEL_ETW | (f.memScan ? TGC_COV_MEMSCAN : 0) |
                 (content_ && pid != selfPid_ ? TGC_COV_FILE_CONTENT : 0) | (flowIndex_ && pid != selfPid_ ? TGC_COV_NET_CONTENT : 0);
    c->InjectState = TGC_INJ_NOT_AVAILABLE;
    c->ProtectionLevel = f.protection;
    c->Mitigations = f.mitigations;
    c->Existing = p.existing ? 1 : 0;
    b.VarW(TGC_OFS(TGC_COVERAGE, Notes), notes);
    b.End();
    recordsEmitted_++;
}

void KernelEtwCollector::OnProcess(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    const uint8_t opcode = h.EventDescriptor.Opcode;
    const uint32_t pid = (uint32_t)ev.U(L"ProcessId");
    const int64_t ts = h.TimeStamp.QuadPart;

    if (opcode == 1 || opcode == 3) {                    // Start / DCStart (rundown of running processes)
        const bool existing = opcode == 3;
        ProcessFacts f = InspectProcess(pid);
        std::wstring note;
        // Delivery lags creation by up to the flush timer. If the process is already gone its PID
        // may have been reused: only trust the handle if its create time matches the event.
        if (f.opened && !existing && (f.createTime > ts + 2 * kSecond || f.createTime < ts - 2 * kSecond)) {
            f = ProcessFacts{};
            note = L"PID reused before inspection.";
        }
        Proc p;
        p.existing = existing;
        p.createTime = f.createTime ? f.createTime : ts;
        if (!f.createTime) note += L" CreateTime approximated from the ETW timestamp.";
        std::wstring shortName = ev.Str(L"ImageFileName");
        if (!f.ntPath.empty()) p.image = f.ntPath;
        else { p.image = shortName; p.pathFromImageLoad = true; }
        if (pid == selfPid_) p.tier = TGC_TIER_EXCLUDED;
        procs_[pid] = p;

        if (!existing) {
            const uint32_t creator = (h.ProcessId != kInvalidPid && h.ProcessId != pid) ? h.ProcessId : 0;
            const uint8_t* sid = nullptr;
            uint32_t sidLen = 0;
            ev.Sid(L"UserSID", sid, sidLen);
            std::wstring cmd = ev.Str(L"CommandLine");

            size_t at = out_.size();
            RecordBuilder b(out_);
            auto* e = b.Begin<TGC_PROCESS_CREATE>(TGC_EV_PROCESS_CREATE, pid, 0, ts);
            e->H.Flags |= TGC_EVF_SRC_ETW;
            e->ParentProcessId = (uint32_t)ev.U(L"ParentId");
            e->CreatorProcessId = creator;
            e->CreatorThreadId = creator ? h.ThreadId : 0;
            e->SessionId = (uint32_t)ev.U(L"SessionId");
            e->CreateTime = p.createTime;
            e->AuthenticationId = f.authId;
            e->IntegrityRid = f.integrityRid;
            b.VarW(TGC_OFS(TGC_PROCESS_CREATE, ImagePath), p.image);
            b.VarW(TGC_OFS(TGC_PROCESS_CREATE, CommandLine), cmd);
            b.Var(TGC_OFS(TGC_PROCESS_CREATE, UserSid), sid, sidLen);
            b.End();
            recordsEmitted_++;
            if (enrich_ && !p.pathFromImageLoad)
                enrich_->OnDriverRecord(reinterpret_cast<const TGC_EVENT_HEADER*>(out_.data() + at));
        }
        EmitCoverage(pid, procs_[pid], ts, f, note);
        return;
    }

    if (opcode == 2) {                                   // End
        auto it = procs_.find(pid);
        RecordBuilder b(out_);
        auto* e = b.Begin<TGC_PROCESS_EXIT>(TGC_EV_PROCESS_EXIT, pid, 0, ts);
        e->H.Flags |= TGC_EVF_SRC_ETW;
        e->ExitStatus = (int32_t)ev.U(L"ExitStatus");
        e->CreateTime = it != procs_.end() ? it->second.createTime : 0;
        b.End();
        recordsEmitted_++;
        if (it != procs_.end()) { it->second.exited = true; it->second.exitTs = ts; }
    }
}

void KernelEtwCollector::OnThread(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    const uint8_t opcode = h.EventDescriptor.Opcode;
    const uint32_t tid = (uint32_t)ev.U(L"TThreadId");
    const uint32_t pid = (uint32_t)ev.U(L"ProcessId");

    if (opcode == 1 || opcode == 3) threads_[tid] = pid;
    if (opcode != 1 && opcode != 2) return;              // rundowns only feed the TID->PID map
    if (!Wanted(pid)) { if (opcode == 2) threads_.erase(tid); return; }

    uint32_t flags = 0, creatorPid = 0, creatorTid = 0;
    if (opcode == 1) {
        auto it = procs_.find(pid);
        bool initial = it != procs_.end() && !it->second.existing && it->second.threadsSeen == 0;
        if (it != procs_.end()) it->second.threadsSeen++;
        // The Start event is logged in the creating thread's context, so the ETW header names
        // the creator: header pid != owning pid means a thread created from another process.
        if (h.ProcessId != kInvalidPid) { creatorPid = h.ProcessId; creatorTid = h.ThreadId; }
        if (initial) flags |= TGC_THF_INITIAL;
        // pid 4 (System) creates worker-factory (thread pool) threads inside every process:
        // that is not cross-process injection, so it is not flagged REMOTE (creator is still recorded).
        else if (creatorPid && creatorPid != 4 && creatorPid != pid) flags |= TGC_THF_REMOTE;
    }
    RecordBuilder b(out_);
    auto* e = b.Begin<TGC_THREAD_EVENT>((uint16_t)(opcode == 1 ? TGC_EV_THREAD_CREATE : TGC_EV_THREAD_EXIT), pid, tid, h.TimeStamp.QuadPart);
    e->H.Flags |= FlagsFor(pid);
    e->CreatorProcessId = creatorPid;
    e->CreatorThreadId = creatorTid;
    e->StartAddress = ev.U(L"Win32StartAddr");
    e->ThreadFlags = flags;
    b.End();
    recordsEmitted_++;
    if (opcode == 2) threads_.erase(tid);
}

void KernelEtwCollector::OnImage(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    if (h.EventDescriptor.Opcode != 10) return;          // Load only; DCStart modules come from the snapshot
    const uint32_t pid = (uint32_t)ev.U(L"ProcessId");
    const uint64_t base = ev.U(L"ImageBase");
    std::wstring path = ev.Str(L"FileName");

    auto it = procs_.find(pid);
    if (it != procs_.end() && it->second.pathFromImageLoad) {
        // The process exited before we could ask for its path; the exe is its first image load.
        const std::wstring& shortName = it->second.image;
        if (path.size() > shortName.size() && path[path.size() - shortName.size() - 1] == L'\\' &&
            _wcsicmp(path.c_str() + path.size() - shortName.size(), shortName.c_str()) == 0) {
            it->second.image = path;
            it->second.pathFromImageLoad = false;
            if (enrich_) enrich_->OnExistingProcess(pid, it->second.createTime, path);
        }
    }

    size_t at = out_.size();
    RecordBuilder b(out_);
    auto* e = b.Begin<TGC_IMAGE_LOAD>(TGC_EV_IMAGE_LOAD, pid, 0, h.TimeStamp.QuadPart);
    e->H.Flags |= FlagsFor(pid);
    e->ImageBase = base;
    e->ImageSize = ev.U(L"ImageSize");
    e->SignatureLevel = (uint8_t)ev.U(L"SignatureLevel");
    e->SignatureType = (uint8_t)ev.U(L"SignatureType");
    e->SystemModeImage = (pid == 0 || pid == 4 || base >= 0xFFFF800000000000ull) ? 1 : 0;
    b.VarW(TGC_OFS(TGC_IMAGE_LOAD, ImagePath), path);
    b.End();
    recordsEmitted_++;
    if (enrich_) enrich_->OnDriverRecord(reinterpret_cast<const TGC_EVENT_HEADER*>(out_.data() + at));
}

// ================================================================================ file I/O

void KernelEtwCollector::OnFileIo(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    const uint8_t opcode = h.EventDescriptor.Opcode;
    const int64_t ts = h.TimeStamp.QuadPart;

    switch (opcode) {
    case 0: case 32: case 36:                            // Name / FileCreate / FileRundown: FileKey -> name
        fileNames_[ev.U(L"FileObject")] = ev.Str(L"FileName");
        return;
    case 35:                                             // FileDelete (name no longer valid)
        fileNames_.erase(ev.U(L"FileObject"));
        return;
    case 66:                                             // Close: the file object is gone
        files_.erase(ev.U(L"FileObject"));
        return;
    case 76: {                                           // OperationEnd: completes the op started by IrpPtr
        auto it = pending_.find(ev.U(L"IrpPtr"));
        if (it == pending_.end()) return;
        CompleteOp(it->second, true, (int32_t)ev.U(L"NtStatus"), ev.U(L"ExtraInfo"));
        pending_.erase(it);
        return;
    }
    case 64: case 65: case 67: case 68: case 69: case 70: case 71: break;
    default: return;                                     // QueryInfo, DirEnum, FSControl, Flush...: phase 2
    }

    Pending p{};
    p.tid = (uint32_t)ev.U(L"TTID");
    p.pid = PidForThread(p.tid, h.ProcessId);
    if (!Wanted(p.pid)) return;
    p.ts = ts;
    p.fileObject = ev.U(L"FileObject");
    p.fileKey = ev.U(L"FileKey");
    switch (opcode) {
    case 64:
        p.op = Op::Create;
        p.createOptions = (uint32_t)ev.U(L"CreateOptions");
        p.attributes = (uint32_t)ev.U(L"FileAttributes");
        p.share = (uint32_t)ev.U(L"ShareAccess");
        p.path = ev.Str(L"OpenPath");
        if (files_.size() < kMaxFiles) { auto& fo = files_[p.fileObject]; fo = FileObj{}; fo.name = p.path; fo.pid = p.pid; }
        break;
    case 65: p.op = Op::Cleanup; break;
    case 67: case 68:
        p.op = opcode == 67 ? Op::Read : Op::Write;
        p.offset = (int64_t)ev.U(L"Offset");
        p.ioSize = (uint32_t)ev.U(L"IoSize");
        p.ioFlags = (uint32_t)ev.U(L"IoFlags");
        break;
    default:
        p.op = opcode == 69 ? Op::SetInfo : opcode == 70 ? Op::Delete : Op::Rename;
        p.infoClass = (uint32_t)ev.U(L"InfoClass");
        p.extraInfo = ev.U(L"ExtraInfo");
        break;
    }

    const uint64_t irp = ev.U(L"IrpPtr");
    auto old = pending_.find(irp);
    if (old != pending_.end()) { CompleteOp(old->second, false, 0, 0); pending_.erase(old); }
    if (pending_.size() >= kMaxPending) {
        for (auto& [k, v] : pending_) CompleteOp(v, false, 0, 0);
        pending_.clear();
    }
    pending_.emplace(irp, std::move(p));
}

void KernelEtwCollector::CompleteOp(const Pending& p, bool haveStatus, int32_t status, uint64_t extraInfo) {
    uint16_t flags = FlagsFor(p.pid);
    if (!haveStatus) { flags |= TGC_EVF_PRE_OPERATION; opsWithoutStatus_++; }

    auto fo = files_.find(p.fileObject);
    std::wstring name;
    if (fo != files_.end()) name = fo->second.name;
    else if (auto fn = fileNames_.find(p.fileKey); fn != fileNames_.end()) name = fn->second;

    ContentJob job;
    bool submit = false;
    const size_t recAt = out_.size();
    RecordBuilder b(out_);
    switch (p.op) {
    case Op::Create: {
        auto* e = b.Begin<TGC_FILE_CREATE>(TGC_EV_FILE_CREATE, p.pid, p.tid, p.ts);
        e->H.Flags |= flags;
        e->FileKey = p.fileObject;
        e->MajorFunction = 0;                            // IRP_MJ_CREATE (ETW does not expose pipe-create separately)
        e->ShareAccess = p.share;
        e->CreateOptions = p.createOptions & 0x00FFFFFF;
        e->CreateDisposition = p.createOptions >> 24;
        e->FileAttributes = p.attributes;
        e->Status = status;
        e->VolumeDeviceType = DeviceTypeForPath(p.path);
        e->Information = extraInfo;
        b.VarW(TGC_OFS(TGC_FILE_CREATE, FileName), p.path);
        if (haveStatus && status < 0 && fo != files_.end()) files_.erase(fo);
        break;
    }
    case Op::Read: case Op::Write: {
        const bool read = p.op == Op::Read;
        const uint32_t xfer = haveStatus ? (uint32_t)extraInfo : 0;
        if (fo != files_.end()) {
            if (read) { fo->second.bytesRead += xfer; fo->second.readOps++; }
            else {
                fo->second.bytesWritten += xfer;
                fo->second.writeOps++;
                auto& ex = fo->second.extents;
                if (xfer && status >= 0) {
                    if (!ex.empty() && ex.back().first + (int64_t)ex.back().second == p.offset && ex.back().second + xfer > ex.back().second)
                        ex.back().second += xfer;                    // sequential write: extend the last range
                    else if (ex.size() < 64)
                        ex.emplace_back(p.offset, xfer);
                }
            }
        }
        if (consumers_.count(p.pid)) return;            // telemetry consumer writing its output: totals only
        auto* e = b.Begin<TGC_FILE_IO>((uint16_t)(read ? TGC_EV_FILE_READ : TGC_EV_FILE_WRITE), p.pid, p.tid, p.ts);
        e->H.Flags |= flags;
        e->FileKey = p.fileObject;
        e->Offset = p.offset;
        e->RequestedLength = p.ioSize;
        e->TransferredLength = xfer;
        e->Status = status;
        e->IrpFlags = p.ioFlags;
        if (read && haveStatus && status >= 0 && xfer && ContentWanted(p.pid) && ContentReconstructor::Eligible(name)) {
            job.kind = ContentJob::Read;
            job.refSeq = e->H.Sequence;
            job.offset = p.offset;
            job.length = xfer;
            submit = true;
        }
        b.VarW(TGC_OFS(TGC_FILE_IO, FileName), name);
        break;
    }
    case Op::SetInfo: case Op::Delete: case Op::Rename: {
        if (p.op == Op::Delete && haveStatus && status >= 0 && fo != files_.end()) fo->second.deletePending = true;
        auto* e = b.Begin<TGC_FILE_SETINFO>(TGC_EV_FILE_SETINFO, p.pid, p.tid, p.ts);
        e->H.Flags |= flags;
        e->FileKey = p.fileObject;
        e->InfoClass = p.infoClass;
        e->Status = status;
        b.VarW(TGC_OFS(TGC_FILE_SETINFO, FileName), name);
        b.Var(TGC_OFS(TGC_FILE_SETINFO, RawInfo), &p.extraInfo, sizeof(p.extraInfo));   // ETW ExtraInfo (op-specific)
        break;
    }
    case Op::Cleanup: {
        auto* e = b.Begin<TGC_FILE_CLEANUP>(TGC_EV_FILE_CLEANUP, p.pid, p.tid, p.ts);
        e->H.Flags |= flags;
        e->FileKey = p.fileObject;
        if (fo != files_.end()) {
            e->BytesRead = fo->second.bytesRead;
            e->BytesWritten = fo->second.bytesWritten;
            e->ReadOps = fo->second.readOps;
            e->WriteOps = fo->second.writeOps;
            e->DeletePending = fo->second.deletePending ? 1 : 0;
            // Something was written through this handle: capture the written ranges and the file hash.
            if (fo->second.bytesWritten && !fo->second.deletePending && ContentWanted(p.pid) &&
                ContentReconstructor::Eligible(name)) {
                job.kind = ContentJob::Close;
                job.refSeq = e->H.Sequence;
                job.extents = fo->second.extents;
                submit = true;
            }
        }
        b.VarW(TGC_OFS(TGC_FILE_CLEANUP, FileName), name);
        break;
    }
    }
    b.End();
    recordsEmitted_++;
    if (submit) {
        job.pid = p.pid;
        job.tid = p.tid;
        job.ts = p.ts;
        job.fileKey = p.fileObject;
        job.path = name;
        if (!content_->Submit(std::move(job)))      // queue full: no CONTENT will follow, say so here
            reinterpret_cast<TGC_EVENT_HEADER*>(out_.data() + recAt)->Flags |= TGC_EVF_DATA_UNAVAILABLE;
    }
}

bool KernelEtwCollector::ContentWanted(uint32_t pid) const {
    if (!content_ || consumers_.count(pid)) return false;
    auto it = procs_.find(pid);
    return it == procs_.end() || it->second.tier == TGC_TIER_FULL;
}

// ================================================================================ registry

void KernelEtwCollector::OnRegistry(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    const uint8_t opcode = h.EventDescriptor.Opcode;
    const uint64_t kcb = ev.U(L"KeyHandle");

    switch (opcode) {
    case 22: case 24: case 25: kcbs_[kcb] = ev.Str(L"KeyName"); return;   // KCBCreate / rundown begin/end
    case 23: kcbs_.erase(kcb); return;                                   // KCBDelete
    default: break;
    }

    uint32_t cls;
    bool isRead = false, valueOp = false;
    switch (opcode) {
    case 10: cls = kRegPostCreateKeyEx; break;
    case 11: cls = kRegPostOpenKeyEx; isRead = true; break;
    case 12: cls = kRegPreDeleteKey; break;
    case 13: cls = kRegPreQueryKey; isRead = true; break;
    case 14: cls = kRegPreSetValueKey; valueOp = true; break;
    case 15: cls = kRegPreDeleteValueKey; valueOp = true; break;
    case 16: cls = kRegPostQueryValueKey; valueOp = true; isRead = true; break;
    case 17: cls = kRegPreEnumerateKey; isRead = true; break;
    case 18: cls = kRegPreEnumerateValueKey; valueOp = true; isRead = true; break;
    case 19: cls = kRegPreQueryMultipleValueKey; valueOp = true; isRead = true; break;
    case 20: cls = kRegPreSetInformationKey; break;
    case 21: cls = kRegPreFlushKey; break;
    case 28: cls = kRegPreSetKeySecurity; break;
    case 29: cls = kRegPreQueryKeySecurity; isRead = true; break;
    default: return;                                     // Virtualize, Close (very high volume, no signal)
    }
    if (isRead && !opt_.registryReads) return;

    const uint32_t pid = h.ProcessId != kInvalidPid ? h.ProcessId : PidForThread(h.ThreadId, kInvalidPid);
    if (!Wanted(pid)) return;

    std::wstring name = ev.Str(L"KeyName");
    std::wstring keyPath, valueName;
    auto base = kcb ? kcbs_.find(kcb) : kcbs_.end();
    if (valueOp) {
        keyPath = base != kcbs_.end() ? base->second : std::wstring();
        valueName = name;
    } else if (base != kcbs_.end()) {
        keyPath = name.empty() ? base->second : base->second + L"\\" + name;   // relative open/create
    } else {
        keyPath = name;                                  // absolute (\REGISTRY\...) or base key unknown
    }
    if (isRead && !AdmitRegistryRead(pid, cls, (int32_t)ev.U(L"Status"), keyPath, valueName, h.TimeStamp.QuadPart)) return;

    RecordBuilder b(out_);
    auto* e = b.Begin<TGC_REGISTRY_EVENT>(TGC_EV_REGISTRY, pid, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= FlagsFor(pid);
    if (opcode == 14) e->H.Flags |= TGC_EVF_DATA_UNAVAILABLE;   // value data: phase 2 (Kernel-Registry provider / re-read)
    e->NotifyClass = cls;
    e->Status = (int32_t)ev.U(L"Status");
    b.VarW(TGC_OFS(TGC_REGISTRY_EVENT, KeyPath), keyPath);
    b.VarW(TGC_OFS(TGC_REGISTRY_EVENT, ValueName), valueName);
    b.End();
    recordsEmitted_++;
}

void KernelEtwCollector::OnKernelRegistry(const EtwEvent& ev) {
    const auto& h = ev.rec->EventHeader;
    const uint16_t id = h.EventDescriptor.Id;
    const uint64_t keyObj = ev.U(L"KeyObject");
    const int32_t status = (int32_t)ev.U(L"Status");

    if (id == 13) { keyObjs_.erase(keyObj); return; }     // CloseKey: bookkeeping only (very high volume)

    auto lookup = [&](uint64_t obj) -> std::wstring {
        auto it = obj ? keyObjs_.find(obj) : keyObjs_.end();
        return it != keyObjs_.end() ? it->second : std::wstring();
    };

    std::wstring keyPath, valueName;
    if (id == 1 || id == 2) {                            // CreateKey / OpenKey
        std::wstring base = ev.Str(L"BaseName");
        std::wstring rel = ev.Str(L"RelativeName");
        if (base.empty()) base = lookup(ev.U(L"BaseObject"));
        if (!rel.empty() && rel[0] == L'\\') keyPath = rel;
        else if (base.empty()) keyPath = rel;
        else keyPath = rel.empty() ? base : base + L"\\" + rel;
        if (status >= 0 && keyObj && !keyPath.empty() && keyPath[0] == L'\\' && keyObjs_.size() < 2 * kMaxFiles)
            keyObjs_[keyObj] = keyPath;
    } else {
        std::wstring name = ev.Str(L"KeyName");
        if (!name.empty() && name[0] == L'\\') keyPath = std::move(name);
        else {
            keyPath = lookup(keyObj);
            if (keyPath.empty()) keyPath = std::move(name);
        }
        if (id == 5 || id == 6 || id == 7) valueName = ev.Str(L"ValueName");
    }
    if (!keyPath.empty() && keyPath[0] == L'\\') regResolved_++; else regUnresolved_++;

    uint32_t cls;
    bool isRead = false;
    switch (id) {
    case 1: cls = kRegPostCreateKeyEx; break;
    case 2: cls = kRegPostOpenKeyEx; isRead = true; break;
    case 3: cls = kRegPreDeleteKey; break;
    case 4: cls = kRegPreQueryKey; isRead = true; break;
    case 5: cls = kRegPreSetValueKey; break;
    case 6: cls = kRegPreDeleteValueKey; break;
    case 7: cls = kRegPostQueryValueKey; isRead = true; break;
    case 8: cls = kRegPreEnumerateKey; isRead = true; break;
    case 9: cls = kRegPreEnumerateValueKey; isRead = true; break;
    case 10: cls = kRegPreQueryMultipleValueKey; isRead = true; break;
    case 11: cls = kRegPreSetInformationKey; break;
    case 12: cls = kRegPreFlushKey; break;
    case 14: cls = kRegPreQueryKeySecurity; isRead = true; break;
    case 15: cls = kRegPreSetKeySecurity; break;
    default: return;
    }
    if (id == 3 && status >= 0) keyObjs_.erase(keyObj);
    if (isRead && !opt_.registryReads) return;

    const uint32_t pid = h.ProcessId != kInvalidPid ? h.ProcessId : PidForThread(h.ThreadId, kInvalidPid);
    if (!Wanted(pid)) return;
    if (isRead && !AdmitRegistryRead(pid, cls, status, keyPath, valueName, h.TimeStamp.QuadPart)) return;
    const uint16_t flags = FlagsFor(pid);

    // Value data written (SetValueKey) or returned (QueryValueKey; key info for Query/Enumerate).
    const uint8_t* data = nullptr;
    uint32_t dataLen = 0;
    ev.Bytes(L"CapturedData", data, dataLen);
    uint32_t fullLen = (uint32_t)ev.U(L"DataSize", dataLen);
    const uint32_t valueType = (uint32_t)ev.U(L"Type");
    const bool wantContent = !(flags & TGC_EVF_TIER_METADATA);
    uint16_t extra = 0;

    // Windows leaves CapturedData empty for SetValueKey in a normal (non-autologger) session, so
    // read the value back. It is what is in the registry now (ETW delivery lags ~1 s), so the
    // record is marked RECONSTRUCTED, and dropped to DATA_UNAVAILABLE if the type has changed or
    // the key/value is already gone. Budgeted so a registry storm cannot stall the consumer.
    std::vector<uint8_t> reread;
    if (id == 5 && status >= 0 && wantContent && (!data || !dataLen)) {
        const int64_t now = h.TimeStamp.QuadPart;
        if (now - rereadWindow_ > kSecond) { rereadWindow_ = now; rereadsInWindow_ = 0; }
        DWORD type = 0;
        bool truncated = false;
        if (rereadsInWindow_ >= kRegRereadsPerSecond) {
            extra |= TGC_EVF_DATA_UNAVAILABLE;
            regRereadSkipped_++;
        } else {
            rereadsInWindow_++;
            if (ReadRegistryValue(keyPath, valueName, reread, type, truncated) && type == valueType) {
                data = reread.data();
                dataLen = (uint32_t)reread.size();
                extra |= TGC_EVF_RECONSTRUCTED | (truncated ? TGC_EVF_DATA_TRUNCATED : 0);
                regRereadOk_++;
            } else {
                extra |= TGC_EVF_DATA_UNAVAILABLE;
                regRereadFailed_++;
            }
        }
    }

    RecordBuilder b(out_);
    auto* e = b.Begin<TGC_REGISTRY_EVENT>(TGC_EV_REGISTRY, pid, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= flags | extra;
    e->NotifyClass = cls;
    e->Status = status;
    e->ValueType = valueType;
    e->DataLength = fullLen;
    const bool content = wantContent && data && dataLen;
    if (content && fullLen > dataLen) e->H.Flags |= TGC_EVF_DATA_TRUNCATED;
    b.VarW(TGC_OFS(TGC_REGISTRY_EVENT, KeyPath), keyPath);
    b.VarW(TGC_OFS(TGC_REGISTRY_EVENT, ValueName), valueName);
    if (content) b.Var(TGC_OFS(TGC_REGISTRY_EVENT, Data), data, dataLen);
    b.End();
    recordsEmitted_++;
}

// ================================================================================ network

void KernelEtwCollector::OnTcp(const EtwEvent& ev, bool udp) {
    const auto& h = ev.rec->EventHeader;
    const uint8_t opcode = h.EventDescriptor.Opcode;
    const bool v6 = opcode >= 26;
    const uint8_t op = v6 ? (uint8_t)(opcode - 16) : opcode;   // IPv6 opcodes are the IPv4 ones + 16
    // 10 Send, 11 Recv, 12 Connect, 13 Disconnect, 15 Accept (UDP: Send/Recv only)
    if (op != 10 && op != 11 && (udp || (op != 12 && op != 13 && op != 15))) return;

    const uint32_t pid = (uint32_t)ev.U(L"PID");
    if (!Wanted(pid)) return;
    const uint32_t size = (uint32_t)ev.U(L"size");

    TGC_NET_TUPLE t{};
    t.AddressFamily = v6 ? 23 : 2;
    t.Protocol = udp ? 17 : 6;
    const uint8_t* a; uint32_t n;
    if (ev.Bytes(L"saddr", a, n) && n <= 16) memcpy(t.LocalAddress, a, n);       // network byte order, as the driver
    if (ev.Bytes(L"daddr", a, n) && n <= 16) memcpy(t.RemoteAddress, a, n);
    t.LocalPort = _byteswap_ushort((uint16_t)ev.U(L"sport"));                  // ETW ports are big-endian
    t.RemotePort = _byteswap_ushort((uint16_t)ev.U(L"dport"));
    const int64_t ts = h.TimeStamp.QuadPart;
    const uint16_t flags = FlagsFor(pid);

    if (udp) {
        // UDP Recv events describe the datagram (saddr = sender), unlike TCP events, which are
        // always from the local endpoint's point of view. Normalise to local/remote.
        if (op == 11) {
            std::swap(t.LocalPort, t.RemotePort);
            uint8_t tmp[16];
            memcpy(tmp, t.LocalAddress, 16);
            memcpy(t.LocalAddress, t.RemoteAddress, 16);
            memcpy(t.RemoteAddress, tmp, 16);
        }
        if (flowIndex_) flowIndex_->SetUdp(t.AddressFamily, t.LocalPort, FlowIndex::Owner{ pid, 0, ContentWanted(pid) });
        if (!opt_.netPerPacket) return;
        t.Direction = op == 11 ? 1 : 0;
        RecordBuilder b(out_);
        auto* e = b.Begin<TGC_NET_DATA>(TGC_EV_NET_DATA, pid, h.ThreadId != kInvalidPid ? h.ThreadId : 0, ts);
        e->H.Flags |= flags;
        e->Direction = op == 11 ? TGC_NETD_RECV : TGC_NETD_SEND;
        e->IndicatedLength = size;
        e->Tuple = t;
        b.End();
        recordsEmitted_++;
        return;
    }

    FlowKey key{ pid, t };
    auto it = flows_.find(key);
    auto image = [&]() -> std::wstring { auto p = procs_.find(pid); return p != procs_.end() ? p->second.image : std::wstring(); };
    auto emitConnection = [&](uint32_t kind, const Flow& f) {
        TGC_NET_TUPLE tt = t;
        tt.Direction = f.direction;
        RecordBuilder b(out_);
        auto* e = b.Begin<TGC_NET_CONNECTION>(TGC_EV_NET_CONNECTION, pid, 0, ts);
        e->H.Flags |= flags;
        e->Kind = kind;
        e->FlowId = f.id;
        e->Tuple = tt;
        b.VarW(TGC_OFS(TGC_NET_CONNECTION, AppPath), image());
        if (dns_) b.VarW(TGC_OFS(TGC_NET_CONNECTION, RemoteHost), dns_->Lookup(tt.AddressFamily, tt.RemoteAddress));
        b.End();
        recordsEmitted_++;
    };

    if (op == 12 || op == 15) {                          // Connect / Accept
        Flow f{ nextFlowId_++, ts };
        f.direction = op == 15 ? 1 : 0;
        flows_[key] = f;
        if (flowIndex_) flowIndex_->SetTcp(t, FlowIndex::Owner{ pid, f.id, ContentWanted(pid) });
        emitConnection(op == 15 ? TGC_NETK_ACCEPT : TGC_NETK_CONNECT, f);
        return;
    }
    if (it == flows_.end()) {
        // Connection older than the session (or its connect event was lost): announce it once.
        if (op == 13) return;
        Flow f{ nextFlowId_++, ts };
        it = flows_.emplace(key, f).first;
        if (flowIndex_) flowIndex_->SetTcp(t, FlowIndex::Owner{ pid, f.id, ContentWanted(pid) });
        emitConnection(TGC_NETK_ESTABLISHED, f);
    }
    Flow& f = it->second;
    if (op == 13) {                                      // Disconnect
        TGC_NET_TUPLE tt = t;
        tt.Direction = f.direction;
        RecordBuilder b(out_);
        auto* e = b.Begin<TGC_NET_FLOW_END>(TGC_EV_NET_FLOW_END, pid, 0, ts);
        e->H.Flags |= flags;
        e->FlowId = f.id;
        e->BytesSent = f.sent;
        e->BytesReceived = f.received;
        e->EstablishedTime = f.established;
        e->Tuple = tt;
        b.End();
        recordsEmitted_++;
        if (flowIndex_) flowIndex_->EndTcp(t);
        flows_.erase(it);
        return;
    }
    const bool recv = op == 11;
    const uint64_t offset = recv ? f.received : f.sent;
    (recv ? f.received : f.sent) += size;
    if (!opt_.netPerPacket) return;
    TGC_NET_TUPLE tt = t;
    tt.Direction = f.direction;
    RecordBuilder b(out_);
    auto* e = b.Begin<TGC_NET_DATA>(TGC_EV_NET_DATA, pid, 0, ts);
    e->H.Flags |= flags;                                 // metadata only: payload comes with packet capture (phase 2)
    e->FlowId = f.id;
    e->StreamOffset = offset;
    e->Direction = recv ? TGC_NETD_RECV : TGC_NETD_SEND;
    e->IndicatedLength = size;
    e->Tuple = tt;
    b.End();
    recordsEmitted_++;
}

} // namespace tgc
