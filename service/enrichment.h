// enrichment.h - asynchronous enrichment of kernel records + capture policy.
//
// For each new process / image: static analysis (hash, signature, imports, suspicious
// APIs) emitted once per unique file version, then a capture tier is chosen and pushed
// to the driver. Every decision is itself emitted (TGC_EV_POLICY_DECISION) so the SIEM
// always knows when content was deliberately reduced for a process.
#pragma once
#include "common.h"
#include "pe_analysis.h"
#include <deque>
#include <unordered_set>

namespace tgc {

struct PolicyOptions {
    bool tieringEnabled = true;        // false => everything FULL (maximum collection)
    bool reduceWindowsSigned = true;   // Windows-signed, non-LOLBin => METADATA (still all events)
};

class Enrichment {
public:
    Enrichment(BatchingSink& sink, IPolicySink& link, PolicyOptions opt);
    ~Enrichment() { Stop(); }

    void Start(int workers = 2);
    void Stop();

    // Called on the driver reader / ETW consumer thread for every record: must be cheap.
    void OnDriverRecord(const TGC_EVENT_HEADER* rec);
    // Called by the snapshot for processes that existed before the sensor started.
    void OnExistingProcess(uint32_t pid, int64_t createTime, const std::wstring& ntImagePath);

private:
    struct Job {
        enum Kind { Process, Image } kind;
        uint32_t pid;
        int64_t createTime;
        std::wstring path;
    };
    void Worker();
    void Handle(const Job& j);
    uint32_t DecideTier(const PeReport* r, const std::wstring& path, std::wstring& reason);

    BatchingSink& sink_;
    IPolicySink& link_;
    PolicyOptions opt_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Job> q_;
    bool stop_ = false;
    std::vector<std::thread> workers_;
    std::unordered_set<std::wstring> lolbins_;
};

} // namespace tgc
