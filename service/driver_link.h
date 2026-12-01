// driver_link.h - drains the kernel sensor over its filter communication port.
#pragma once
#include "common.h"

namespace tgc {

struct DriverTotals {
    std::atomic<uint64_t> queued{ 0 }, dropped{ 0 }, bytesDropped{ 0 }, queueBytes{ 0 };
    std::atomic<bool> connected{ false };
};

class DriverLink : public IPolicySink {
public:
    // onRecord: called for every validated record (used for enrichment);
    // onBatch:  called once per drained buffer with all records (forwarded as-is).
    using RecordFn = std::function<void(const TGC_EVENT_HEADER* rec)>;
    using BatchFn  = std::function<void(Batch)>;

    DriverLink(TGC_CONFIG cfg, RecordFn onRecord, BatchFn onBatch)
        : cfg_(cfg), onRecord_(std::move(onRecord)), onBatch_(std::move(onBatch)) {}
    ~DriverLink() { Stop(); }

    // One reader preserves queue order end-to-end; more readers raise throughput but
    // batches may then interleave (consumers can re-order by Header.Sequence).
    void Start(int readerThreads = 1);
    void Stop();

    bool SetConfig(const TGC_CONFIG& cfg);
    bool SetProcessPolicy(uint32_t pid, int64_t createTime, uint32_t tier) override;
    const DriverTotals& Totals() const { return totals_; }

private:
    bool EnsureConnected();
    void ReaderLoop();
    bool SendCommand(const TGC_COMMAND& cmd);

    TGC_CONFIG cfg_;
    RecordFn onRecord_;
    BatchFn onBatch_;
    std::mutex portMu_;
    HANDLE port_ = INVALID_HANDLE_VALUE;
    std::atomic<bool> stop_{ false };
    std::vector<std::thread> readers_;
    DriverTotals totals_;
};

} // namespace tgc
