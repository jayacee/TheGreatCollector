// kernel_etw.h - user-mode replacement for the kernel driver's telemetry (BLUEPRINT-USERMODE.md, P1).
//
// A private ETW *system logger* session (EVENT_TRACE_SYSTEM_LOGGER_MODE, does not take the
// "NT Kernel Logger" slot) delivers process, thread, image, file I/O, registry and TCP/UDP
// events. They are normalised into the SAME TGC_* records the driver produced, so consumers
// and the SIEM mapping work unchanged. Every record carries TGC_EVF_SRC_ETW.
//
// All table state (processes, threads, file objects, IRPs, registry KCBs, flows) lives on the
// single ETW consumer thread, so the hot path takes no locks.
#pragma once
#include "common.h"
#include "content.h"
#include "etw_decoder.h"
#include "flow_index.h"
#include "aggregator.h"
#include <unordered_map>

namespace tgc {

class Enrichment;
struct ProcessFacts;

struct KernelEtwOptions {
    bool fileIo = true;
    bool registry = true;
    bool registryReads = true;      // opens, queries, enumerations: the noisiest source
    bool network = true;
    bool netPerPacket = true;       // one NET_DATA (metadata only) per TCP/UDP send/recv
};

class KernelEtwCollector : public IPolicySink {
public:
    KernelEtwCollector(BatchingSink& sink, KernelEtwOptions opt) : sink_(sink), opt_(opt) {}
    ~KernelEtwCollector() override { Stop(); }

    void SetEnrichment(Enrichment* e) { enrich_ = e; }
    // Phase 2: file content is requested from here; flow ownership is published for packet capture.
    void SetContent(ContentReconstructor* c) { content_ = c; }
    void SetFlowIndex(FlowIndex* f) { flowIndex_ = f; }
    // Registry reads are aggregated (aggregator.h); network connections get the resolved host name.
    void SetAggregator(Aggregator* a) { agg_ = a; }
    void SetDnsCache(DnsCache* d) { dns_ = d; }
    bool Start(std::wstring& err);
    void Stop();

    // Called every 10 s from the service loop: restarts the session if someone stopped it
    // and fills the user-mode fields of TGC_SENSOR_STATS.
    void Watchdog(TGC_SENSOR_STATS* stats);

    bool SetProcessPolicy(uint32_t pid, int64_t createTime, uint32_t tier) override;

    // An authorized pipe consumer: its per-operation file read/write records are suppressed
    // (writing the telemetry it receives would otherwise generate more telemetry). Totals stay
    // in FILE_CLEANUP, and the suppression is announced with a POLICY_DECISION record.
    void SetConsumer(uint32_t pid, bool active);

private:
    // ---- per-thread-owned tables (consumer thread only) ----
    struct Proc {
        int64_t createTime = 0;
        std::wstring image;             // NT path when known, else the short name from ETW
        uint32_t tier = TGC_TIER_FULL;
        uint32_t threadsSeen = 0;
        bool existing = false;          // from rundown
        bool exited = false;
        bool pathFromImageLoad = false; // waiting for the exe's image load to learn the full path
        int64_t exitTs = 0;
    };
    struct FileObj {
        std::wstring name;
        uint32_t pid = 0;
        uint64_t bytesRead = 0, bytesWritten = 0;
        uint32_t readOps = 0, writeOps = 0;
        bool deletePending = false;
        std::vector<std::pair<int64_t, uint32_t>> extents;   // written ranges (merged, capped) for content at close
    };
    enum class Op : uint8_t { Create, Read, Write, SetInfo, Delete, Rename, Cleanup };
    struct Pending {
        Op op;
        uint32_t pid, tid;
        int64_t ts;
        uint64_t fileObject, fileKey;
        int64_t offset;
        uint32_t ioSize, ioFlags, infoClass;
        uint32_t createOptions, attributes, share;
        uint64_t extraInfo;
        std::wstring path;              // Create only
    };
    struct FlowKey {
        uint32_t pid;
        TGC_NET_TUPLE t;                // Direction always 0 inside the key
        bool operator==(const FlowKey& o) const { return memcmp(this, &o, sizeof(*this)) == 0; }
    };
    struct FlowKeyHash {
        size_t operator()(const FlowKey& k) const {
            const uint8_t* p = reinterpret_cast<const uint8_t*>(&k);
            size_t h = 1469598103934665603ull;
            for (size_t i = 0; i < sizeof(k); i++) h = (h ^ p[i]) * 1099511628211ull;
            return h;
        }
    };
    struct Flow {
        uint64_t id;
        int64_t established;
        uint64_t sent = 0, received = 0;
        uint8_t direction = 0;
    };

    static void WINAPI EventThunk(PEVENT_RECORD rec);
    static ULONG WINAPI BufferThunk(PEVENT_TRACE_LOGFILEW lf);
    void OnEvent(const EVENT_RECORD* rec);
    void OnBuffer();

    void OnProcess(const EtwEvent& ev);
    void OnThread(const EtwEvent& ev);
    void OnImage(const EtwEvent& ev);
    void OnFileIo(const EtwEvent& ev);
    void OnRegistry(const EtwEvent& ev);          // classic MOF events (fallback)
    void OnKernelRegistry(const EtwEvent& ev);    // Microsoft-Windows-Kernel-Registry (preferred)
    void OnTcp(const EtwEvent& ev, bool udp);

    void CompleteOp(const Pending& p, bool haveStatus, int32_t status, uint64_t extraInfo);
    void Sweep(int64_t now);
    uint32_t PidForThread(uint32_t tid, uint32_t headerPid) const;
    bool Wanted(uint32_t pid) const;      // false for EXCLUDED tier (the collector itself)
    uint16_t FlagsFor(uint32_t pid) const;
    bool ContentWanted(uint32_t pid) const;   // FULL tier and not a telemetry consumer
    void EmitCoverage(uint32_t pid, const Proc& p, int64_t ts, const ProcessFacts& f, const std::wstring& extraNote);
    void Flush();

    bool OpenSession(std::wstring& err);

    BatchingSink& sink_;
    KernelEtwOptions opt_;
    Enrichment* enrich_ = nullptr;
    ContentReconstructor* content_ = nullptr;
    FlowIndex* flowIndex_ = nullptr;
    Aggregator* agg_ = nullptr;
    DnsCache* dns_ = nullptr;
    bool AdmitRegistryRead(uint32_t pid, uint32_t cls, int32_t status, const std::wstring& key, const std::wstring& value, int64_t ts);
    EtwDecoder decoder_;

    std::unordered_map<uint32_t, Proc> procs_;
    std::unordered_map<uint32_t, uint32_t> threads_;          // tid -> pid
    std::unordered_map<uint64_t, FileObj> files_;             // FileObject -> state
    std::unordered_map<uint64_t, std::wstring> fileNames_;    // FileKey -> name (Name/FileCreate/Rundown)
    std::unordered_map<uint64_t, Pending> pending_;           // IrpPtr -> op awaiting OperationEnd
    std::unordered_map<uint64_t, std::wstring> kcbs_;         // KCB -> full key path (classic events)
    std::unordered_map<uint64_t, std::wstring> keyObjs_;      // key object -> full path (Kernel-Registry, seeded from handles)
    bool kernelRegistry_ = false;                             // Kernel-Registry provider enabled on the session
    uint64_t regResolved_ = 0, regUnresolved_ = 0;
    uint64_t regRereadOk_ = 0, regRereadFailed_ = 0, regRereadSkipped_ = 0;
    int64_t rereadWindow_ = 0;
    uint32_t rereadsInWindow_ = 0;
    int64_t lastRegLog_ = 0;
    std::unordered_map<FlowKey, Flow, FlowKeyHash> flows_;
    std::unordered_map<uint32_t, int64_t> consumers_;         // pid -> CreateTime of authorized pipe consumers
    uint64_t nextFlowId_ = 1;
    int64_t lastSweep_ = 0;
    std::vector<uint8_t> out_;                                // records not yet handed to the sink
    const uint32_t selfPid_ = GetCurrentProcessId();

    // policy updates from Enrichment workers, applied on the consumer thread
    struct PolicyUpdate { uint32_t pid; int64_t createTime; uint32_t tier; int consumer; };   // consumer: -1 n/a, 0 off, 1 on
    std::mutex policyMu_;
    std::vector<PolicyUpdate> policyQ_;

    // session
    std::vector<uint8_t> props_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread consumer_;
    std::mutex lifecycleMu_;

    // stats (written by the consumer thread, read by the service loop)
    std::atomic<uint64_t> eventsProcessed_{ 0 }, recordsEmitted_{ 0 }, opsWithoutStatus_{ 0 },
        sessionRestarts_{ 0 }, decodeFailures_{ 0 };
    std::atomic<bool> running_{ false };
};

} // namespace tgc
