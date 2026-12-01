// etw_collector.h - user-mode ETW providers that complement the kernel sensor.
//
// High-value events are decoded into structured records (field layouts verified against the
// providers' manifests on Windows 10 19045):
//   Kernel-Audit-API-Calls  5 OpenProcess, 6 OpenThread, 2 TerminateProcess, 4 SetThreadContext -> HANDLE_OP
//   PowerShell              4104 script block                                          -> SCRIPT
//   AMSI                    1101 scan (de-obfuscated content)                           -> SCRIPT
//   DNS-Client              3008 query completed, logged in the requesting process     -> DNS
//   TaskScheduler           106/140/141 registered/updated/deleted, 129 task process   -> TASK
// Everything else is forwarded raw (provider, id, payload) as before. Repeats of read-type
// events are folded into AGGREGATE records (see aggregator.h).
#pragma once
#include "common.h"
#include "aggregator.h"
#include "etw_decoder.h"

namespace tgc {

struct EtwProviderSpec {
    GUID guid;
    const wchar_t* name;
    UCHAR level;
    ULONGLONG matchAnyKeyword;
};

class EtwCollector {
public:
    EtwCollector(BatchingSink& sink, Aggregator* agg = nullptr, DnsCache* dns = nullptr) : sink_(sink), agg_(agg), dns_(dns) {}
    ~EtwCollector() { Stop(); }
    bool Start(std::wstring& err);
    void Stop();
    std::atomic<uint64_t> decoded{ 0 };

    // Processes one event as if delivered by the session (public for the self-tests, which feed
    // hand-built events through the real decoders), and takes what it produced.
    void Handle(const EVENT_RECORD* rec);
    std::vector<uint8_t> TakePending() { std::lock_guard lk(mu_); std::vector<uint8_t> v; v.swap(pending_); return v; }

private:
    static void WINAPI OnEvent(PEVENT_RECORD rec);
    bool DecodeHandleOp(const EtwEvent& ev, std::vector<uint8_t>& out);
    bool DecodeScript(const EtwEvent& ev, bool amsi, std::vector<uint8_t>& out);
    bool DecodeDns(const EtwEvent& ev, std::vector<uint8_t>& out);
    bool DecodeTask(const EtwEvent& ev, std::vector<uint8_t>& out);
    void Raw(const EVENT_RECORD* rec, std::vector<uint8_t>& out);
    std::wstring TargetImage(uint32_t pid);

    BatchingSink& sink_;
    Aggregator* agg_;
    DnsCache* dns_;
    EtwDecoder decoder_;                 // consumer thread only
    std::unordered_map<uint32_t, std::pair<int64_t, std::wstring>> images_;   // pid -> (create time, image); consumer thread only
    uint64_t session_ = 0;
    uint64_t trace_ = 0;
    std::thread th_;
    std::vector<uint8_t> props_;
    std::mutex mu_;
    std::vector<uint8_t> pending_;
    std::thread flusher_;
    std::atomic<bool> stop_{ false };
};

} // namespace tgc
