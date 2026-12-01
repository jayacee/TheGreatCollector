// etw_collector.cpp - see etw_collector.h.
#include "etw_collector.h"
#include <evntrace.h>

#pragma comment(lib, "advapi32.lib")

namespace tgc {
namespace {

constexpr wchar_t kSessionName[] = L"TheGreatCollector-UserETW";

constexpr GUID kAuditApi   = { 0xE02A841C, 0x75A3, 0x4FA7, { 0xAF, 0xC8, 0xAE, 0x09, 0xCF, 0x9B, 0x7F, 0x23 } };
constexpr GUID kPowerShell = { 0xA0C1853B, 0x5C40, 0x4B15, { 0x87, 0x66, 0x3C, 0xF1, 0xC5, 0x8F, 0x98, 0x5A } };
constexpr GUID kAmsi       = { 0x2A576B87, 0x09A7, 0x520E, { 0xC2, 0x1A, 0x49, 0x42, 0xF0, 0x27, 0x1D, 0x67 } };
constexpr GUID kDnsClient  = { 0x1C95126E, 0x7EEA, 0x49A9, { 0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D } };
constexpr GUID kTaskSched  = { 0xDE7B24EA, 0x73C8, 0x4A09, { 0x98, 0x5D, 0x5B, 0xDA, 0xDC, 0xFA, 0x90, 0x17 } };

// Providers usable WITHOUT Protected Process Light. (Microsoft-Windows-Threat-Intelligence,
// {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}, gives remote alloc/write/protect/APC/SetThreadContext
// events but requires an ELAM-signed PPL antimalware service - see BLUEPRINT.md.)
const EtwProviderSpec kProviders[] = {
    { kDnsClient, L"Microsoft-Windows-DNS-Client", 5, ~0ull },
    { kPowerShell, L"Microsoft-Windows-PowerShell", 5, ~0ull },
    { kAmsi, L"Microsoft-Antimalware-Scan-Interface", 5, ~0ull },
    { kAuditApi, L"Microsoft-Windows-Kernel-Audit-API-Calls", 5, ~0ull },
    { { 0x1418EF04, 0xB0B4, 0x4623, { 0xBF, 0x7E, 0xD7, 0x4A, 0xB4, 0x7B, 0xBD, 0xAA } }, L"Microsoft-Windows-WMI-Activity", 5, ~0ull },
    { kTaskSched, L"Microsoft-Windows-TaskScheduler", 5, ~0ull },
    { { 0x099614A5, 0x5DD7, 0x4788, { 0x8B, 0xC9, 0xE2, 0x9F, 0x43, 0xDB, 0x28, 0xFC } }, L"Microsoft-Windows-LDAP-Client", 5, ~0ull },
    { { 0xE13C0D23, 0xCCBC, 0x4E12, { 0x93, 0x1B, 0xD9, 0xCC, 0x2E, 0xEE, 0x27, 0xE4 } }, L"Microsoft-Windows-DotNETRuntime", 4, 0x8 | 0x10 /* Loader|Jit */ },
};

constexpr uint32_t kMaxContent = 64 * 1024;      // bytes of AMSI content / chars*2 of script text kept per record

std::wstring Hex32(uint32_t v) { wchar_t b[16]; swprintf_s(b, L"%08x", v); return b; }

std::wstring GuidStr(const GUID& g) {
    wchar_t b[40];
    swprintf_s(b, L"%08lx%04x%04x", g.Data1, g.Data2, g.Data3);
    return b;
}

} // namespace

void WINAPI EtwCollector::OnEvent(PEVENT_RECORD rec) {
    static_cast<EtwCollector*>(rec->UserContext)->Handle(rec);
}

void EtwCollector::Handle(const EVENT_RECORD* rec) {
    const auto& h = rec->EventHeader;
    if (h.ProcessId == GetCurrentProcessId()) return;     // no feedback loop
    const GUID& g = h.ProviderId;
    const uint16_t id = h.EventDescriptor.Id;

    std::vector<uint8_t> out;
    bool done = false;
    try {
        bool known = (IsEqualGUID(g, kAuditApi) && (id == 2 || id == 4 || id == 5 || id == 6)) ||
                     (IsEqualGUID(g, kPowerShell) && id == 4104) || (IsEqualGUID(g, kAmsi) && id == 1101) ||
                     (IsEqualGUID(g, kDnsClient) && id == 3008) ||
                     (IsEqualGUID(g, kTaskSched) && (id == 106 || id == 140 || id == 141 || id == 129));
        EtwEvent ev;
        if (known && decoder_.Decode(rec, ev)) {
            if (IsEqualGUID(g, kAuditApi)) done = DecodeHandleOp(ev, out);
            else if (IsEqualGUID(g, kPowerShell)) done = DecodeScript(ev, false, out);
            else if (IsEqualGUID(g, kAmsi)) done = DecodeScript(ev, true, out);
            else if (IsEqualGUID(g, kDnsClient)) done = DecodeDns(ev, out);
            else done = DecodeTask(ev, out);
            if (done) decoded++;
        }
    } catch (const std::exception&) {
        out.clear();
        done = false;                                     // a decode problem must not lose the event
    }
    if (!done) Raw(rec, out);
    if (out.empty()) return;
    std::lock_guard lk(mu_);
    pending_.insert(pending_.end(), out.begin(), out.end());
}

void EtwCollector::Raw(const EVENT_RECORD* rec, std::vector<uint8_t>& out) {
    const auto& h = rec->EventHeader;
    if (agg_) {
        // Undecoded events (WMI-Activity chatter above all): first of each kind per window in full.
        AggInfo a;
        a.pid = h.ProcessId;
        a.recordType = TGC_EV_ETW;
        a.operation = h.EventDescriptor.Id;
        a.provider = h.ProviderId;
        std::wstring key = L"E|" + std::to_wstring(h.ProcessId) + L"|" + GuidStr(h.ProviderId) + L"|" + std::to_wstring(h.EventDescriptor.Id);
        if (!agg_->Admit(key, h.TimeStamp.QuadPart, a)) return;
    }
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_ETW_EVENT>(TGC_EV_ETW, h.ProcessId, h.ThreadId, h.TimeStamp.QuadPart);
    e->ProviderId = h.ProviderId;
    e->EventId = h.EventDescriptor.Id;
    e->Version = h.EventDescriptor.Version;
    e->Opcode = h.EventDescriptor.Opcode;
    e->Level = h.EventDescriptor.Level;
    e->Channel = h.EventDescriptor.Channel;
    e->Task = h.EventDescriptor.Task;
    e->Keyword = h.EventDescriptor.Keyword;
    b.Var(TGC_OFS(TGC_ETW_EVENT, UserData), rec->UserData, rec->UserDataLength);
    b.End();
}

// Kernel-Audit-API-Calls is logged in the CALLER's context: the header pid is the process that
// opened / terminated / changed the context of the target.
bool EtwCollector::DecodeHandleOp(const EtwEvent& ev, std::vector<uint8_t>& out) {
    const auto& h = ev.rec->EventHeader;
    const uint16_t id = h.EventDescriptor.Id;
    const uint32_t target = (uint32_t)ev.U(L"TargetProcessId");
    const uint32_t targetTid = (uint32_t)ev.U(L"TargetThreatId", ev.U(L"TargetThreadId"));   // the manifest spells it "Threat"
    const uint32_t access = (uint32_t)ev.U(L"DesiredAccess");
    const int32_t status = (int32_t)ev.U(L"ReturnCode");
    if (agg_) {
        AggInfo a;
        a.pid = h.ProcessId; a.recordType = TGC_EV_HANDLE_OP; a.operation = id; a.status = status; a.target = target; a.access = access;
        std::wstring key = L"H|" + std::to_wstring(h.ProcessId) + L"|" + std::to_wstring(id) + L"|" + std::to_wstring(target) + L"|" +
                           std::to_wstring(targetTid) + L"|" + Hex32(access) + L"|" + Hex32((uint32_t)status);
        if (!agg_->Admit(key, h.TimeStamp.QuadPart, a)) return true;   // counted
    }
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_HANDLE_OP>(TGC_EV_HANDLE_OP, h.ProcessId, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= TGC_EVF_SRC_ETW;
    e->TargetProcessId = target;
    e->TargetThreadId = targetTid;
    e->ObjectKind = (id == 6 || id == 4) ? TGC_OBJ_THREAD : TGC_OBJ_PROCESS;
    e->Operation = id == 2 ? TGC_HOP_TERMINATE : id == 4 ? TGC_HOP_SET_CONTEXT : TGC_HOP_CREATE;
    e->OriginalDesiredAccess = access;
    e->DesiredAccess = access;
    e->Status = status;
    e->Api = id;
    // The target's image travels with the record: consumers can't rely on having seen that
    // process's start or snapshot (records before the snapshot, partial captures, pid reuse),
    // and "who is reading lsass" must not depend on it.
    b.VarW(TGC_OFS(TGC_HANDLE_OP, TargetImage), TargetImage(target));
    b.End();
    return true;
}

// Image path of a running process, cached by (pid, creation time) so a reused pid is never
// given its predecessor's name. Only records sent in full get here (repeats are aggregated),
// so the OpenProcess cost is a few hundred calls a minute. A process that has already exited
// keeps its last known name; one never seen gets an empty name.
std::wstring EtwCollector::TargetImage(uint32_t pid) {
    if (pid == 0) return L"Idle";
    auto it = images_.find(pid);
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return it != images_.end() ? it->second.second : std::wstring();
    FILETIME c{}, x{}, k{}, u{};
    GetProcessTimes(hp, &c, &x, &k, &u);
    const int64_t created = ((int64_t)c.dwHighDateTime << 32) | c.dwLowDateTime;
    if (it != images_.end() && it->second.first == created) { CloseHandle(hp); return it->second.second; }
    wchar_t path[MAX_PATH * 2];
    DWORD n = ARRAYSIZE(path);
    std::wstring image = QueryFullProcessImageNameW(hp, 0, path, &n) ? std::wstring(path, n) : (pid == 4 ? L"System" : L"");
    CloseHandle(hp);
    if (images_.size() > 8192) images_.clear();
    images_[pid] = { created, image };
    return image;
}

bool EtwCollector::DecodeScript(const EtwEvent& ev, bool amsi, std::vector<uint8_t>& out) {
    const auto& h = ev.rec->EventHeader;
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_SCRIPT>(TGC_EV_SCRIPT, h.ProcessId, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= TGC_EVF_SRC_ETW;
    if (amsi) {
        e->Source = TGC_SCRIPT_AMSI;
        e->ScanResult = (uint32_t)ev.U(L"scanResult");
        e->ContentSize = (uint32_t)ev.U(L"contentsize");
        e->OriginalSize = (uint32_t)ev.U(L"originalsize");
        e->Filtered = (uint32_t)ev.U(L"contentFiltered");
        const uint8_t* p; uint32_t n;
        ev.Bytes(L"content", p, n);
        if (n > kMaxContent) { n = kMaxContent; b.Rec<TGC_SCRIPT>()->H.Flags |= TGC_EVF_DATA_TRUNCATED; }
        std::wstring app = ev.Str(L"appname"), name = ev.Str(L"contentname");
        b.VarW(TGC_OFS(TGC_SCRIPT, Id), app);
        b.VarW(TGC_OFS(TGC_SCRIPT, Name), name);
        b.Var(TGC_OFS(TGC_SCRIPT, Text), p, n);
    } else {
        e->Source = TGC_SCRIPT_POWERSHELL;
        e->Part = (uint32_t)ev.U(L"MessageNumber");
        e->Parts = (uint32_t)ev.U(L"MessageTotal");
        std::wstring text = ev.Str(L"ScriptBlockText"), id = ev.Str(L"ScriptBlockId"), path = ev.Str(L"Path");
        if (text.size() * 2 > kMaxContent) { text.resize(kMaxContent / 2); b.Rec<TGC_SCRIPT>()->H.Flags |= TGC_EVF_DATA_TRUNCATED; }
        b.VarW(TGC_OFS(TGC_SCRIPT, Id), id);
        b.VarW(TGC_OFS(TGC_SCRIPT, Name), path);
        b.VarW(TGC_OFS(TGC_SCRIPT, Text), text);
    }
    b.End();
    return true;
}

// 3008 "query completed" is logged by dnsapi.dll inside the process that asked, so the header pid
// is the real requester (packet capture only sees the DNS Client service).
bool EtwCollector::DecodeDns(const EtwEvent& ev, std::vector<uint8_t>& out) {
    const auto& h = ev.rec->EventHeader;
    std::wstring name = ev.Str(L"QueryName"), results = ev.Str(L"QueryResults");
    const uint32_t type = (uint32_t)ev.U(L"QueryType");
    const int32_t status = (int32_t)ev.U(L"QueryStatus");
    if (dns_ && status == 0) dns_->Add(name, results);
    if (agg_) {
        AggInfo a;
        a.pid = h.ProcessId; a.recordType = TGC_EV_DNS; a.operation = type; a.status = status; a.key = name;
        std::wstring key = L"D|" + std::to_wstring(h.ProcessId) + L"|" + std::to_wstring(type) + L"|" + std::to_wstring(status) + L"|" + name;
        if (!agg_->Admit(key, h.TimeStamp.QuadPart, a)) return true;
    }
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_DNS>(TGC_EV_DNS, h.ProcessId, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= TGC_EVF_SRC_ETW;
    e->QueryType = type;
    e->Status = status;
    e->Options = ev.U(L"QueryOptions");
    b.VarW(TGC_OFS(TGC_DNS, Name), name);
    b.VarW(TGC_OFS(TGC_DNS, Results), results);
    b.End();
    return true;
}

bool EtwCollector::DecodeTask(const EtwEvent& ev, std::vector<uint8_t>& out) {
    const auto& h = ev.rec->EventHeader;
    const uint16_t id = h.EventDescriptor.Id;
    RecordBuilder b(out);
    auto* e = b.Begin<TGC_TASK>(TGC_EV_TASK, h.ProcessId, h.ThreadId, h.TimeStamp.QuadPart);
    e->H.Flags |= TGC_EVF_SRC_ETW;
    e->Action = id == 106 ? TGC_TASK_REGISTERED : id == 140 ? TGC_TASK_UPDATED : id == 141 ? TGC_TASK_DELETED : TGC_TASK_LAUNCHED;
    e->TaskProcessId = (uint32_t)ev.U(L"ProcessID");
    std::wstring task = ev.Str(L"TaskName"), user = ev.Str(L"UserContext"), path = ev.Str(L"Path");
    if (user.empty()) user = ev.Str(L"UserName");
    b.VarW(TGC_OFS(TGC_TASK, TaskName), task);
    b.VarW(TGC_OFS(TGC_TASK, User), user);
    b.VarW(TGC_OFS(TGC_TASK, Path), path);
    b.End();
    return true;
}

bool EtwCollector::Start(std::wstring& err) {
    size_t nameBytes = sizeof(kSessionName);
    props_.assign(sizeof(EVENT_TRACE_PROPERTIES) + nameBytes, 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_.data());
    auto reset = [&] {
        memset(props_.data(), 0, props_.size());
        p->Wnode.BufferSize = (ULONG)props_.size();
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 2;                       // system time: same clock domain as everything else
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->BufferSize = 256;                              // KB
        p->MinimumBuffers = 64;
        p->MaximumBuffers = 512;
        p->FlushTimer = 1;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    };

    // A previous crashed instance may have left the session running.
    reset();
    ControlTraceW(0, kSessionName, p, EVENT_TRACE_CONTROL_STOP);
    reset();
    TRACEHANDLE session = 0;
    ULONG st = StartTraceW(&session, kSessionName, p);
    if (st != ERROR_SUCCESS) { err = L"StartTrace failed " + std::to_wstring(st); return false; }
    session_ = session;

    for (const auto& prov : kProviders) {
        ENABLE_TRACE_PARAMETERS etp{};
        etp.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        etp.EnableProperty = EVENT_ENABLE_PROPERTY_PROCESS_START_KEY | EVENT_ENABLE_PROPERTY_SID;
        ULONG e = EnableTraceEx2(session, &prov.guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, prov.level,
                                 prov.matchAnyKeyword, 0, 0, &etp);
        if (e != ERROR_SUCCESS) Log(L"ETW: enabling %s failed (%lu)", prov.name, e);
    }

    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(kSessionName);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;   // timestamps as FILETIME
    lf.EventRecordCallback = &EtwCollector::OnEvent;
    lf.Context = this;
    TRACEHANDLE trace = OpenTraceW(&lf);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { err = L"OpenTrace failed"; Stop(); return false; }
    trace_ = trace;

    th_ = std::thread([trace] { TRACEHANDLE t = trace; ProcessTrace(&t, 1, nullptr, nullptr); });
    flusher_ = std::thread([this] {
        while (!stop_) {
            Sleep(200);
            std::vector<uint8_t> chunk;
            { std::lock_guard lk(mu_); chunk.swap(pending_); }
            if (agg_) agg_->MaybeFlush(NowFileTime(), chunk);      // closes the aggregation window when due
            sink_.Append(chunk);
        }
    });
    Log(L"ETW session started (%zu providers; decoding handle access, PowerShell, AMSI, DNS, scheduled tasks%s)",
        std::size(kProviders), agg_ && agg_->Enabled() ? L"; repeats aggregated per 60 s" : L"");
    return true;
}

void EtwCollector::Stop() {
    if (session_) {
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_.data());
        memset(props_.data(), 0, props_.size());
        p->Wnode.BufferSize = (ULONG)props_.size();
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(session_, nullptr, p, EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
    }
    if (trace_) { CloseTrace(trace_); trace_ = 0; }
    if (th_.joinable()) th_.join();
    stop_ = true;
    if (flusher_.joinable()) flusher_.join();
    std::vector<uint8_t> rest;
    { std::lock_guard lk(mu_); rest.swap(pending_); }
    if (agg_) agg_->MaybeFlush(NowFileTime(), rest, true);
    sink_.Append(rest);
}

} // namespace tgc
