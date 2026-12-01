// content.h - "what was read / written": file bytes read back from disk after ETW reports the
// operation (BLUEPRINT-USERMODE.md 2.2). Content arrives as separate TGC_CONTENT records linked to
// the FILE_READ / FILE_CLEANUP record by RefSequence, so metadata is never delayed by content.
//
// Safety rules (enforced here, not configurable):
//   * only regular files on local disk volumes: never pipes, mailslots, devices, network shares
//     (reading those consumes or changes data, or causes network traffic)
//   * shared read-only opens at very low I/O priority, last-access time preserved
//   * a global I/O budget; over budget the record says so (TGC_CR_BUDGET) instead of reading
//   * never the collector's own files (spool, log, state)
#pragma once
#include "common.h"
#include <array>
#include <deque>
#include <unordered_map>

namespace tgc {

struct ContentOptions {
    bool enabled = true;
    uint32_t readBytes = 4096;                  // per FILE_READ
    uint32_t extentBytes = 4096;                // per written range
    uint32_t writeBytesPerClose = 64 * 1024;    // all written ranges of one handle
    uint64_t hashMaxBytes = 256ull << 20;       // whole-file SHA-256 cap
    uint64_t bytesPerSecond = 32ull << 20;
    uint32_t opsPerSecond = 2000;
    size_t maxQueue = 50000;
};

struct ContentJob {
    enum Kind : uint8_t { Read, Close } kind = Read;
    uint32_t pid = 0, tid = 0;
    int64_t ts = 0;                               // operation time (FILETIME)
    uint64_t refSeq = 0, fileKey = 0;
    std::wstring path;                            // NT path
    int64_t offset = 0;                           // Read
    uint32_t length = 0;                          // Read: bytes the read transferred
    std::vector<std::pair<int64_t, uint32_t>> extents;   // Close: written ranges (merged)
    std::vector<std::pair<uint64_t, uint32_t>> alsoFor;  // Read: identical reads coalesced into this job (refSeq, tid)
    uint64_t coalesceKey = 0;
};

class ContentReconstructor {
public:
    ContentReconstructor(BatchingSink& sink, ContentOptions opt);
    ~ContentReconstructor() { Stop(); }
    void Start(int threads = 2);
    void Stop();

    bool Submit(ContentJob&& job);              // false (and counted) when the queue is full
    static bool Eligible(const std::wstring& ntPath);

    std::atomic<uint64_t> captured{ 0 }, unavailable{ 0 }, bytesRead{ 0 }, queueDropped{ 0 }, coalesced{ 0 };

private:
    void Worker();
    void DoRead(const ContentJob& j);
    void DoClose(const ContentJob& j);
    HANDLE Open(const std::wstring& ntPath, uint32_t& result);
    bool TakeBudget(uint64_t bytes);
    void Emit(const ContentJob& j, uint32_t method, uint32_t result, int64_t offset, uint64_t opLength,
              int64_t lastWrite, const uint8_t* data, uint32_t len, const uint8_t* sha);
    void EmitRead(const ContentJob& j, uint32_t result, int64_t lastWrite, const uint8_t* data, uint32_t len, const uint8_t* sha);

    BatchingSink& sink_;
    ContentOptions opt_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<ContentJob> q_;
    std::unordered_map<uint64_t, ContentJob*> queuedReads_;  // coalesce key -> queued job (deque elements do not move)
    bool stop_ = false;
    std::vector<std::thread> workers_;

    std::mutex budgetMu_;
    ULONGLONG budgetSecond_ = 0;
    uint64_t budgetBytes_ = 0;
    uint32_t budgetOps_ = 0;

    // read de-duplication: (path, offset, length, LastWriteTime) -> SHA-256 of what was captured
    std::mutex dedupMu_;
    std::unordered_map<uint64_t, std::array<uint8_t, 32>> seen_;
    std::deque<uint64_t> seenOrder_;
};

} // namespace tgc
