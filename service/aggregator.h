// aggregator.h - volume control without losing the baseline, and the DNS name cache.
//
// Aggregator: read-type operations repeat constantly (98 % of registry records were reads; the
// same OpenProcess / DNS lookup / WMI event recurs every few seconds). Per 60 s window the FIRST
// occurrence of each distinct operation is sent in full, so nothing new is ever hidden; identical
// ones after it are only counted and reported in one AGGREGATE record when the window closes.
// Writes and anything security-relevant by itself (process/thread/image, file writes, scripts)
// are never aggregated.
//
// DnsCache: remote address -> the name it was resolved from, filled from DNS-Client answers, so
// network connections can carry the host name the process asked for.
#pragma once
#include "common.h"
#include <unordered_map>
#include <ws2tcpip.h>

#pragma comment(lib, "ws2_32.lib")

namespace tgc {

struct AggInfo {
    uint32_t pid = 0, recordType = 0, operation = 0, target = 0, access = 0;
    int32_t status = 0;
    GUID provider{};
    std::wstring key, name;
};

class Aggregator {
public:
    explicit Aggregator(bool enabled = true, int64_t windowFileTime = 60ll * 10'000'000, size_t maxKeys = 300000)
        : enabled_(enabled), window_(windowFileTime), maxKeys_(maxKeys) {}

    bool Enabled() const { return enabled_; }

    /// True: send this record in full (first in the window, or aggregation off/full).
    /// False: it was counted and will be reported in the window's AGGREGATE record.
    bool Admit(const std::wstring& key, int64_t ts, const AggInfo& info) {
        if (!enabled_) return true;
        std::lock_guard lk(mu_);
        if (windowStart_ == 0) windowStart_ = ts;
        auto it = map_.find(key);
        if (it == map_.end()) {
            if (map_.size() >= maxKeys_) { full_ = true; return true; }   // flushed on the next MaybeFlush
            map_.emplace(key, Entry{ info });
            return true;
        }
        Entry& e = it->second;
        if (e.count == 0) e.first = ts;
        e.count++;
        e.last = ts;
        suppressed++;
        return false;
    }

    /// Closes the window when it is due (or when forced / the table is full) and appends one
    /// AGGREGATE record per operation that was repeated.
    void MaybeFlush(int64_t now, std::vector<uint8_t>& out, bool force = false) {
        if (!enabled_) return;
        std::lock_guard lk(mu_);
        if (windowStart_ == 0) { windowStart_ = now; return; }
        if (!force && !full_ && now - windowStart_ < window_) return;
        for (auto& [k, e] : map_) {
            if (e.count == 0) continue;
            RecordBuilder b(out);
            auto* a = b.Begin<TGC_AGGREGATE>(TGC_EV_AGGREGATE, e.info.pid, 0, now);
            a->H.Flags |= TGC_EVF_SRC_ETW;
            a->RecordType = e.info.recordType;
            a->Operation = e.info.operation;
            a->Status = e.info.status;
            a->Count = e.count;
            a->FirstTime = e.first;
            a->LastTime = e.last;
            a->WindowStart = windowStart_;
            a->Provider = e.info.provider;
            a->Target = e.info.target;
            a->Access = e.info.access;
            b.VarW(TGC_OFS(TGC_AGGREGATE, Key), e.info.key);
            b.VarW(TGC_OFS(TGC_AGGREGATE, Name), e.info.name);
            b.End();
            records++;
        }
        map_.clear();
        full_ = false;
        windowStart_ = now;
    }

    std::atomic<uint64_t> suppressed{ 0 }, records{ 0 };

private:
    struct Entry {
        AggInfo info;
        uint32_t count = 0;
        int64_t first = 0, last = 0;
    };
    const bool enabled_;
    const int64_t window_;
    const size_t maxKeys_;
    std::mutex mu_;
    std::unordered_map<std::wstring, Entry> map_;
    int64_t windowStart_ = 0;
    bool full_ = false;
};

class DnsCache {
public:
    /// results as DNS-Client reports them, e.g. "type:  5 edge.example.net;::ffff:1.2.3.4;2a00::1;"
    void Add(const std::wstring& name, const std::wstring& results) {
        if (name.empty()) return;
        std::lock_guard lk(mu_);
        if (map_.size() > 100000) map_.clear();
        size_t i = 0;
        while (i < results.size()) {
            size_t j = results.find(L';', i);
            if (j == std::wstring::npos) j = results.size();
            std::wstring a = results.substr(i, j - i);
            i = j + 1;
            while (!a.empty() && a.front() == L' ') a.erase(0, 1);
            if (a.empty() || a.rfind(L"type:", 0) == 0) continue;           // CNAME entries etc.
            if (a.rfind(L"::ffff:", 0) == 0) a = a.substr(7);                // IPv4-mapped
            IN6_ADDR v6; IN_ADDR v4;
            if (InetPtonW(AF_INET, a.c_str(), &v4) == 1) map_[Key(2, reinterpret_cast<const uint8_t*>(&v4), 4)] = name;
            else if (InetPtonW(AF_INET6, a.c_str(), &v6) == 1) map_[Key(23, reinterpret_cast<const uint8_t*>(&v6), 16)] = name;
        }
    }

    std::wstring Lookup(uint16_t family, const uint8_t addr[16]) {
        std::lock_guard lk(mu_);
        auto it = map_.find(Key(family, addr, family == 2 ? 4 : 16));
        return it == map_.end() ? std::wstring() : it->second;
    }

private:
    static std::string Key(uint16_t family, const uint8_t* a, size_t n) {
        std::string k(1, (char)family);
        k.append(reinterpret_cast<const char*>(a), n);
        return k;
    }
    std::mutex mu_;
    std::unordered_map<std::string, std::wstring> map_;
};

} // namespace tgc
