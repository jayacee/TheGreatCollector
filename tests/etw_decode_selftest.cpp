// etw_decode_selftest.cpp - feeds hand-built events, laid out exactly as the providers' manifests
// declare them, through the real EtwCollector decoders and the Aggregator. TDH resolves the layout
// from the registered manifest by provider + event id + version, so no live session (and no
// elevation) is needed.
//   Kernel-Audit-API-Calls 5 / 6, PowerShell 4104, AMSI 1101, DNS-Client 3008, TaskScheduler 106,
//   WMI-Activity (raw), and aggregation of repeats.
#include "../service/etw_collector.h"
#include <cstdarg>
#include <cstdio>

namespace tgc {
void Log(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fwprintf(stdout, L"    log: ");
    vfwprintf(stdout, fmt, ap);
    fwprintf(stdout, L"\n");
    va_end(ap);
}
} // namespace tgc

using namespace tgc;

static int gFail = 0;
static void Check(bool ok, const wchar_t* what) { wprintf(L"  [%s] %s\n", ok ? L"PASS" : L"FAIL", what); if (!ok) gFail++; }

struct Collector : IBatchConsumer { void Publish(Batch) override {} };

// payload builder
struct P {
    std::vector<uint8_t> b;
    P& u8(uint8_t v) { b.push_back(v); return *this; }
    P& u32(uint32_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 4); return *this; }
    P& u64(uint64_t v) { b.insert(b.end(), (uint8_t*)&v, (uint8_t*)&v + 8); return *this; }
    P& wz(const std::wstring& s) { b.insert(b.end(), (uint8_t*)s.c_str(), (uint8_t*)s.c_str() + (s.size() + 1) * 2); return *this; }
    P& bytes(const void* p, size_t n) { b.insert(b.end(), (const uint8_t*)p, (const uint8_t*)p + n); return *this; }
};

static EVENT_RECORD Ev(const GUID& provider, uint16_t id, uint8_t version, uint8_t opcode, uint32_t pid, P& p, int64_t ts) {
    EVENT_RECORD r{};
    r.EventHeader.Size = sizeof(EVENT_HEADER);
    r.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
    r.EventHeader.ProviderId = provider;
    r.EventHeader.EventDescriptor.Id = id;
    r.EventHeader.EventDescriptor.Version = version;
    r.EventHeader.EventDescriptor.Opcode = opcode;
    r.EventHeader.EventDescriptor.Level = 4;
    r.EventHeader.ProcessId = pid;
    r.EventHeader.ThreadId = 77;
    r.EventHeader.TimeStamp.QuadPart = ts;
    r.UserData = p.b.data();
    r.UserDataLength = (USHORT)p.b.size();
    return r;
}

static std::vector<const TGC_EVENT_HEADER*> Records(const std::vector<uint8_t>& buf) {
    std::vector<const TGC_EVENT_HEADER*> v;
    for (size_t off = 0; off + sizeof(TGC_EVENT_HEADER) <= buf.size();) {
        auto* h = reinterpret_cast<const TGC_EVENT_HEADER*>(buf.data() + off);
        if (h->Size < sizeof(TGC_EVENT_HEADER) || off + h->Size > buf.size()) break;
        v.push_back(h);
        off += h->Size;
    }
    return v;
}
static void Dump(const wchar_t* what, const std::vector<const TGC_EVENT_HEADER*>& recs) {
    wprintf(L"    %s produced %zu record(s):", what, recs.size());
    for (auto* h : recs) wprintf(L" type 0x%x size %u;", h->Type, h->Size);
    wprintf(L"\n");
}
static std::wstring Str(const TGC_EVENT_HEADER* h, const TGC_VAR& v) { return VarString(reinterpret_cast<const uint8_t*>(h), h->Size, v); }

static const GUID kAudit = { 0xE02A841C, 0x75A3, 0x4FA7, { 0xAF, 0xC8, 0xAE, 0x09, 0xCF, 0x9B, 0x7F, 0x23 } };
static const GUID kPs = { 0xA0C1853B, 0x5C40, 0x4B15, { 0x87, 0x66, 0x3C, 0xF1, 0xC5, 0x8F, 0x98, 0x5A } };
static const GUID kAmsi = { 0x2A576B87, 0x09A7, 0x520E, { 0xC2, 0x1A, 0x49, 0x42, 0xF0, 0x27, 0x1D, 0x67 } };
static const GUID kDns = { 0x1C95126E, 0x7EEA, 0x49A9, { 0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D } };
static const GUID kTask = { 0xDE7B24EA, 0x73C8, 0x4A09, { 0x98, 0x5D, 0x5B, 0xDA, 0xDC, 0xFA, 0x90, 0x17 } };
static const GUID kWmi = { 0x1418EF04, 0xB0B4, 0x4623, { 0xBF, 0x7E, 0xD7, 0x4A, 0xB4, 0x7B, 0xBD, 0xAA } };

int wmain() {
    Collector sinkTarget;
    BatchingSink sink(sinkTarget);
    Aggregator agg(true);
    DnsCache dns;
    EtwCollector etw(sink, &agg, &dns);
    const int64_t t0 = 134405000000000000ll;

    wprintf(L"Handle access (Kernel-Audit-API-Calls)\n");
    {
        P p; p.u32(812).u32(0x1010).u32(0);                                  // OpenProcess(lsass 812, VM_READ|QUERY_LIMITED) ok
        auto e = Ev(kAudit, 5, 0, 0, 4321, p, t0);
        etw.Handle(&e);
        P q; q.u32(900).u32(1234).u32(0x1FFFFF).u32(0xC0000022);             // OpenThread denied
        auto e2 = Ev(kAudit, 6, 0, 0, 4321, q, t0 + 1);
        etw.Handle(&e2);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        if (!(recs.size() == 2 && recs[0]->Type == TGC_EV_HANDLE_OP && recs[1]->Type == TGC_EV_HANDLE_OP)) Dump(L"audit", recs);
        Check(recs.size() == 2 && recs[0]->Type == TGC_EV_HANDLE_OP && recs[1]->Type == TGC_EV_HANDLE_OP, L"two HANDLE_OP records");
        if (recs.size() == 2) {
            auto* a = reinterpret_cast<const TGC_HANDLE_OP*>(recs[0]);
            Check(a->H.ProcessId == 4321 && a->TargetProcessId == 812 && a->DesiredAccess == 0x1010 && a->Api == TGC_HAPI_OPENPROCESS &&
                  a->ObjectKind == TGC_OBJ_PROCESS && a->Status == 0, L"OpenProcess: caller, target, access, api");
            auto* b = reinterpret_cast<const TGC_HANDLE_OP*>(recs[1]);
            Check(b->TargetProcessId == 900 && b->TargetThreadId == 1234 && b->ObjectKind == TGC_OBJ_THREAD && (uint32_t)b->Status == 0xC0000022,
                  L"OpenThread: target thread (manifest field \"TargetThreatId\") and failure status");
        }
        // The target's image is resolved by the sensor: use this test process as the target.
        P s; s.u32(GetCurrentProcessId()).u32(0x1000).u32(0);
        auto e3 = Ev(kAudit, 5, 0, 0, 4321, s, t0 + 2);
        etw.Handle(&e3);
        auto buf3 = etw.TakePending();
        auto recs3 = Records(buf3);
        std::wstring img = recs3.size() == 1 ? Str(recs3[0], reinterpret_cast<const TGC_HANDLE_OP*>(recs3[0])->TargetImage) : L"";
        Check(img.size() > 24 && _wcsicmp(img.c_str() + img.size() - 23, L"etw_decode_selftest.exe") == 0,
              (L"target image resolved by the sensor (" + img + L")").c_str());
    }

    wprintf(L"PowerShell script block (4104)\n");
    {
        P p; p.u32(1).u32(1).wz(L"Write-Host 'TGC-SELFTEST'\r\nGet-Process").wz(L"{11111111-2222-3333-4444-555555555555}").wz(L"C:\\t\\x.ps1");
        auto e = Ev(kPs, 4104, 1, 15, 5555, p, t0 + 2);
        etw.Handle(&e);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        bool ok = recs.size() == 1 && recs[0]->Type == TGC_EV_SCRIPT;
        Check(ok, L"one SCRIPT record");
        if (ok) {
            auto* s = reinterpret_cast<const TGC_SCRIPT*>(recs[0]);
            Check(s->Source == TGC_SCRIPT_POWERSHELL && s->Part == 1 && s->Parts == 1 && Str(recs[0], s->Text) == L"Write-Host 'TGC-SELFTEST'\r\nGet-Process" &&
                  Str(recs[0], s->Name) == L"C:\\t\\x.ps1" && Str(recs[0], s->Id) == L"{11111111-2222-3333-4444-555555555555}", L"text, path, block id, part 1/1");
        }
    }

    wprintf(L"AMSI scan (1101)\n");
    {
        std::wstring content = L"IEX (New-Object Net.WebClient).DownloadString('x')";
        uint8_t hash[32] = { 1, 2, 3 };
        P p; p.u64(0xABCDEF).u8(1).u32(32768).wz(L"PowerShell_C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0").wz(L"")
              .u32((uint32_t)(content.size() * 2)).u32((uint32_t)(content.size() * 2)).bytes(content.c_str(), content.size() * 2).bytes(hash, 32).u32(0);
        auto e = Ev(kAmsi, 1101, 0, 0, 5555, p, t0 + 3);
        etw.Handle(&e);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        bool ok = recs.size() == 1 && recs[0]->Type == TGC_EV_SCRIPT;
        Check(ok, L"one SCRIPT record (amsi)");
        if (ok) {
            auto* s = reinterpret_cast<const TGC_SCRIPT*>(recs[0]);
            Check(s->Source == TGC_SCRIPT_AMSI && s->ScanResult == 32768 && s->ContentSize == content.size() * 2 && Str(recs[0], s->Text) == content &&
                  Str(recs[0], s->Id).rfind(L"PowerShell_", 0) == 0, L"scan result (detected), content bytes, app name");
        }
    }

    wprintf(L"DNS lookup by the requesting process (3008) and the host-name cache\n");
    {
        P p; p.wz(L"tgc-selftest.example").u32(1).u64(0x40000000).u32(0).wz(L"type:  5 edge.example.net;::ffff:203.0.113.7;2001:db8::42;");
        auto e = Ev(kDns, 3008, 0, 0, 12788, p, t0 + 4);
        etw.Handle(&e);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        bool ok = recs.size() == 1 && recs[0]->Type == TGC_EV_DNS;
        if (!ok) Dump(L"dns", recs);
        Check(ok, L"one DNS record");
        if (ok) {
            auto* d = reinterpret_cast<const TGC_DNS*>(recs[0]);
            Check(d->H.ProcessId == 12788 && d->QueryType == 1 && d->Status == 0 && Str(recs[0], d->Name) == L"tgc-selftest.example" &&
                  Str(recs[0], d->Results).find(L"203.0.113.7") != std::wstring::npos, L"requester pid, name, type, answers");
        }
        uint8_t v4[16] = { 203, 0, 113, 7 }, v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 }, other[16] = { 8, 8, 8, 8 };
        Check(dns.Lookup(2, v4) == L"tgc-selftest.example" && dns.Lookup(23, v6) == L"tgc-selftest.example" && dns.Lookup(2, other).empty(),
              L"answers (IPv4-mapped and IPv6) resolve back to the name; unrelated address does not");
    }

    wprintf(L"Scheduled task registered (106)\n");
    {
        P p; p.wz(L"\\TgcSelfTestTask").wz(L"DESKTOP\\user");
        auto e = Ev(kTask, 106, 0, 0, 1700, p, t0 + 5);
        etw.Handle(&e);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        bool ok = recs.size() == 1 && recs[0]->Type == TGC_EV_TASK;
        Check(ok, L"one TASK record");
        if (ok) {
            auto* t = reinterpret_cast<const TGC_TASK*>(recs[0]);
            Check(t->Action == TGC_TASK_REGISTERED && Str(recs[0], t->TaskName) == L"\\TgcSelfTestTask" && Str(recs[0], t->User) == L"DESKTOP\\user", L"action, task name, user");
        }
    }

    wprintf(L"Aggregation of repeats\n");
    {
        etw.TakePending();
        for (int i = 0; i < 5; i++) {                                         // the same OpenProcess 5 times
            P p; p.u32(812).u32(0x1010).u32(0);
            auto e = Ev(kAudit, 5, 0, 0, 4321, p, t0 + 100 + i);
            etw.Handle(&e);
        }
        for (int i = 0; i < 50; i++) {                                        // WMI-Activity chatter (raw), same event id
            P p; p.u32(i);
            auto e = Ev(kWmi, 50, 0, 0, 3808, p, t0 + 200 + i);
            etw.Handle(&e);
        }
        P n; n.u32(999).u32(0x1010).u32(0);                                   // a NEW target: must be sent in full
        auto e = Ev(kAudit, 5, 0, 0, 4321, n, t0 + 300);
        etw.Handle(&e);
        auto buf = etw.TakePending();          // keep the buffer alive: records point into it
        auto recs = Records(buf);
        int handles = 0, raw = 0;
        for (auto* h : recs) { if (h->Type == TGC_EV_HANDLE_OP) handles++; if (h->Type == TGC_EV_ETW) raw++; }
        // the first OpenProcess(812) of this window was already sent in the first test
        Check(handles == 1 && raw == 1, L"repeats are held back; a new target and the first raw event are sent in full");
        std::vector<uint8_t> out;
        agg.MaybeFlush(t0 + 1000, out, true);
        auto aggs = Records(out);
        uint32_t handleCount = 0, wmiCount = 0;
        for (auto* h : aggs) {
            auto* a = reinterpret_cast<const TGC_AGGREGATE*>(h);
            if (a->RecordType == TGC_EV_HANDLE_OP && a->Target == 812) handleCount = a->Count;
            if (a->RecordType == TGC_EV_ETW && a->Operation == 50) wmiCount = a->Count;
        }
        Check(handleCount == 5 && wmiCount == 49, L"window closes with AGGREGATE counts: OpenProcess(812) x5 more, WMI event 50 x49 more");
        Check(agg.suppressed == 54, L"suppressed counter matches");
    }

    sink.Stop();
    wprintf(L"\n%s (%d failure%s)\n", gFail ? L"FAILED" : L"ALL PASSED", gFail, gFail == 1 ? L"" : L"s");
    return gFail ? 1 : 0;
}
