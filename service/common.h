// common.h - service-wide helpers: record builder, batching sink, logging.
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../common/tgc_protocol.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace tgc {

using Batch = std::shared_ptr<const std::vector<uint8_t>>;

void Log(const wchar_t* fmt, ...);

inline int64_t NowFileTime() {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return (int64_t)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
}

// Builds one record in the shared layout, appended to an output buffer.
// Use offsetof(T, Field) for variable fields so buffer growth never invalidates them.
class RecordBuilder {
public:
    explicit RecordBuilder(std::vector<uint8_t>& out) : out_(out) {}

    template <class T>
    T* Begin(uint16_t type, uint32_t pid, uint32_t tid = 0, int64_t timestamp = 0) {
        static_assert(sizeof(T) >= sizeof(TGC_EVENT_HEADER));
        start_ = out_.size();
        out_.resize(start_ + sizeof(T), 0);
        auto* h = reinterpret_cast<TGC_EVENT_HEADER*>(out_.data() + start_);
        h->Type = type;
        h->Flags = TGC_EVF_FROM_SERVICE;
        h->Sequence = ++Seq();
        h->Timestamp = timestamp ? timestamp : NowFileTime();
        h->ProcessId = pid;
        h->ThreadId = tid;
        return Rec<T>();
    }
    template <class T> T* Rec() { return reinterpret_cast<T*>(out_.data() + start_); }

    void Var(size_t fieldOffset, const void* p, size_t n) {
        if (!p || !n) return;
        if (n > TGC_MAX_EVENT_SIZE / 2) { n = TGC_MAX_EVENT_SIZE / 2; Hdr()->Flags |= TGC_EVF_DATA_TRUNCATED; }
        size_t at = out_.size();
        out_.insert(out_.end(), static_cast<const uint8_t*>(p), static_cast<const uint8_t*>(p) + n);
        auto* v = reinterpret_cast<TGC_VAR*>(out_.data() + start_ + fieldOffset);
        v->Offset = (uint32_t)(at - start_);
        v->Length = (uint32_t)n;
    }
    void VarW(size_t fieldOffset, std::wstring_view s) { Var(fieldOffset, s.data(), s.size() * sizeof(wchar_t)); }

    void End() {
        size_t size = out_.size() - start_;
        size_t aligned = TGC_ALIGN8((uint32_t)size);
        out_.resize(start_ + aligned, 0);
        Hdr()->Size = (uint32_t)aligned;
    }

private:
    TGC_EVENT_HEADER* Hdr() { return reinterpret_cast<TGC_EVENT_HEADER*>(out_.data() + start_); }
    static std::atomic<uint64_t>& Seq() { static std::atomic<uint64_t> s{ 0 }; return s; }
    std::vector<uint8_t>& out_;
    size_t start_ = 0;
};

#define TGC_OFS(T, f) offsetof(T, f)

// Receives the capture tier chosen for a process. Implemented by DriverLink (pushes it
// into the kernel) and by KernelEtwCollector (applies it to ETW-derived records).
class IPolicySink {
public:
    virtual ~IPolicySink() = default;
    virtual bool SetProcessPolicy(uint32_t pid, int64_t createTime, uint32_t tier) = 0;
};

// Destination for finished batches (implemented by the pipe server).
class IBatchConsumer {
public:
    virtual ~IBatchConsumer() = default;
    virtual void Publish(Batch b) = 0;
};

// Thread-safe accumulator for service-generated records; flushes every 200 ms or 1 MiB.
class BatchingSink {
public:
    explicit BatchingSink(IBatchConsumer& consumer) : consumer_(consumer) {
        flusher_ = std::thread([this] { Run(); });
    }
    ~BatchingSink() { Stop(); }

    // Build records into a local vector, then Append() it (one lock per batch of records).
    void Append(const std::vector<uint8_t>& records) {
        if (records.empty()) return;
        std::unique_lock lk(mu_);
        buf_.insert(buf_.end(), records.begin(), records.end());
        if (buf_.size() >= (1u << 20)) FlushLocked(lk);
    }
    uint64_t RecordsForwarded() const { return forwarded_.load(); }

    void Stop() {
        {
            std::lock_guard lk(mu_);
            if (stop_) return;
            stop_ = true;
        }
        cv_.notify_all();
        if (flusher_.joinable()) flusher_.join();
    }

private:
    void FlushLocked(std::unique_lock<std::mutex>& lk) {
        if (buf_.empty()) return;
        auto b = std::make_shared<std::vector<uint8_t>>(std::move(buf_));
        buf_.clear();
        lk.unlock();
        forwarded_ += 1;
        consumer_.Publish(b);
        lk.lock();
    }
    void Run() {
        std::unique_lock lk(mu_);
        while (!stop_) {
            cv_.wait_for(lk, std::chrono::milliseconds(200));
            FlushLocked(lk);
        }
        FlushLocked(lk);
    }

    IBatchConsumer& consumer_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::vector<uint8_t> buf_;
    bool stop_ = false;
    std::atomic<uint64_t> forwarded_{ 0 };
    std::thread flusher_;
};

// "\Device\HarddiskVolume3\x" -> "\\?\GLOBALROOT\Device\HarddiskVolume3\x" (openable with CreateFileW)
inline std::wstring NtPathToWin32(std::wstring_view nt) {
    if (nt.size() > 1 && nt[1] == L':') return std::wstring(nt);           // already DOS
    if (nt.rfind(L"\\??\\", 0) == 0) return L"\\\\?\\" + std::wstring(nt.substr(4));
    return L"\\\\?\\GLOBALROOT" + std::wstring(nt);
}

inline std::wstring ToLower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

inline std::wstring_view BaseName(std::wstring_view p) {
    size_t i = p.find_last_of(L"\\/");
    return i == std::wstring_view::npos ? p : p.substr(i + 1);
}

// Safe accessor for a TGC_VAR inside a record of known size.
inline bool VarSpan(const uint8_t* rec, uint32_t recSize, const TGC_VAR& v, const uint8_t*& p, uint32_t& n) {
    p = nullptr; n = 0;
    if (v.Length == 0) return true;
    if (v.Offset < sizeof(TGC_EVENT_HEADER) || v.Offset > recSize || v.Length > recSize - v.Offset) return false;
    p = rec + v.Offset; n = v.Length;
    return true;
}
inline std::wstring VarString(const uint8_t* rec, uint32_t recSize, const TGC_VAR& v) {
    const uint8_t* p; uint32_t n;
    if (!VarSpan(rec, recSize, v, p, n) || !p) return {};
    return std::wstring(reinterpret_cast<const wchar_t*>(p), n / sizeof(wchar_t));
}

} // namespace tgc
