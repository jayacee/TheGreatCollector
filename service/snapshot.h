// snapshot.h - periodic full-state snapshots (the "what exists right now" baseline):
// processes, modules, every open handle (with file names), sockets, and executable
// memory regions (unbacked executable memory = classic injection marker).
#pragma once
#include "common.h"
#include <unordered_map>

namespace tgc {

class Enrichment;

// Names of every registry key object currently open on the system, keyed by kernel object
// address (the same value Microsoft-Windows-Kernel-Registry reports as KeyObject). Used to
// name keys that were opened before the ETW session started. Returns the number added.
size_t CollectKeyObjectNames(std::unordered_map<uint64_t, std::wstring>& out, uint32_t budgetMs);

struct SnapshotOptions {
    bool handles = true;
    bool memory = true;
    bool allMemoryRegions = false;      // false: executable regions only
    uint32_t execRegionCaptureBytes = 4096;
    uint32_t intervalMinutes = 15;
};

class Snapshotter {
public:
    Snapshotter(BatchingSink& sink, Enrichment* enrich, SnapshotOptions opt) : sink_(sink), enrich_(enrich), opt_(opt) {}
    ~Snapshotter() { Stop(); }
    void Start();
    void Stop();
    void RunOnce(bool initial);

private:
    void Processes(bool initial);
    void Handles();
    void Sockets();
    void Memory(uint32_t pid);

    BatchingSink& sink_;
    Enrichment* enrich_;
    SnapshotOptions opt_;
    HANDLE stop_ = nullptr;
    std::thread th_;
};

} // namespace tgc
