// content.cpp - see content.h.
#include "content.h"
#include <bcrypt.h>
#include <algorithm>

#pragma comment(lib, "bcrypt.lib")

namespace tgc {
namespace {

constexpr uint32_t kSkip = 0xFFFF;     // internal: nothing to capture (directory); no record

class Sha256 {
public:
    Sha256() { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &h_, nullptr, 0, nullptr, 0, 0); }
    ~Sha256() { if (h_) BCryptDestroyHash(h_); }
    void Add(const void* p, size_t n) { if (h_ && n) BCryptHashData(h_, (PUCHAR)p, (ULONG)n, 0); }
    bool Done(uint8_t out[32]) { return h_ && BCryptFinishHash(h_, out, 32, 0) >= 0; }
private:
    BCRYPT_HASH_HANDLE h_ = nullptr;
};

void HashOf(const uint8_t* p, size_t n, uint8_t out[32]) {
    Sha256 h;
    h.Add(p, n);
    if (!h.Done(out)) memset(out, 0, 32);
}

uint64_t Fnv(uint64_t h, const void* p, size_t n) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211ull;
    return h;
}

bool ReadAt(HANDLE h, int64_t offset, uint8_t* buf, uint32_t len, uint32_t& got, uint32_t* failResult = nullptr) {
    OVERLAPPED ov{};
    ov.Offset = (DWORD)(offset & 0xFFFFFFFF);
    ov.OffsetHigh = (DWORD)((uint64_t)offset >> 32);
    DWORD n = 0;
    if (!ReadFile(h, buf, len, &n, &ov)) {
        got = 0;
        DWORD e = GetLastError();
        if (e == ERROR_HANDLE_EOF) return true;          // past the end: nothing to capture, not an error
        if (failResult) *failResult = e == ERROR_LOCK_VIOLATION ? TGC_CR_SHARING : TGC_CR_IO_ERROR;   // byte-range locked by the owner
        return false;
    }
    got = n;
    return true;
}

} // namespace

ContentReconstructor::ContentReconstructor(BatchingSink& sink, ContentOptions opt) : sink_(sink), opt_(opt) {}

void ContentReconstructor::Start(int threads) {
    if (!opt_.enabled) return;
    for (int i = 0; i < threads; i++) workers_.emplace_back([this] { Worker(); });
    Log(L"content capture: %d workers, %u B per read, %u B per close, budget %llu MiB/s", threads,
        opt_.readBytes, opt_.writeBytesPerClose, opt_.bytesPerSecond >> 20);
}

void ContentReconstructor::Stop() {
    { std::lock_guard lk(mu_); stop_ = true; }
    cv_.notify_all();
    for (auto& t : workers_) if (t.joinable()) t.join();
    workers_.clear();
}

bool ContentReconstructor::Eligible(const std::wstring& p) {
    // Local disk volumes only. Shadow copies are local too, but reading them is the attacker's
    // job, not ours (and they are huge): excluded.
    static const std::wstring vol = L"\\device\\harddiskvolume";
    if (p.size() <= vol.size() || _wcsnicmp(p.c_str(), vol.c_str(), vol.size()) != 0) return false;
    if (_wcsnicmp(p.c_str(), L"\\Device\\HarddiskVolumeShadowCopy", 32) == 0) return false;
    std::wstring l = ToLower(p);
    if (l.find(L"\\$extend\\") != std::wstring::npos) return false;
    if (l.find(L"\\programdata\\thegreatcollector\\") != std::wstring::npos) return false;   // our own spool/log/state
    std::wstring_view base = BaseName(l);
    if (base == L"pagefile.sys" || base == L"hiberfil.sys" || base == L"swapfile.sys") return false;
    if (!base.empty() && base[0] == L'$') return false;                                       // NTFS metafiles
    // Windows file compression (WOF) reads its private backing stream on the process's behalf;
    // the process's own read of the file is a separate event. The stream itself is not readable.
    if (l.find(L":wofcompresseddata") != std::wstring::npos) return false;
    return true;
}

bool ContentReconstructor::Submit(ContentJob&& job) {
    if (!opt_.enabled || workers_.empty()) return false;
    if (job.kind == ContentJob::Read) {
        std::wstring lower = ToLower(job.path);
        uint64_t k = Fnv(1469598103934665603ull, lower.data(), lower.size() * 2);
        k = Fnv(k, &job.offset, 8);
        job.coalesceKey = Fnv(k, &job.length, 4);
    }
    std::lock_guard lk(mu_);
    if (job.coalesceKey) {
        // The same range of the same file is already waiting (hot files are read over and over):
        // ride along, the worker answers for every reader with one read.
        auto it = queuedReads_.find(job.coalesceKey);
        if (it != queuedReads_.end() && it->second->alsoFor.size() < 256) {
            it->second->alsoFor.emplace_back(job.refSeq, job.tid);
            coalesced++;
            return true;
        }
    }
    if (q_.size() >= opt_.maxQueue) { queueDropped++; return false; }
    q_.push_back(std::move(job));
    if (q_.back().coalesceKey) queuedReads_[q_.back().coalesceKey] = &q_.back();
    cv_.notify_one();
    return true;
}

void ContentReconstructor::Worker() {
    // Background mode lowers this thread's CPU, I/O and memory priority: content never competes
    // with the user's own work.
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (;;) {
        ContentJob j;
        {
            std::unique_lock lk(mu_);
            cv_.wait(lk, [&] { return stop_ || !q_.empty(); });
            if (stop_) return;
            if (q_.front().coalesceKey) queuedReads_.erase(q_.front().coalesceKey);
            j = std::move(q_.front());
            q_.pop_front();
        }
        if (j.kind == ContentJob::Read) DoRead(j); else DoClose(j);
    }
}

bool ContentReconstructor::TakeBudget(uint64_t bytes) {
    std::lock_guard lk(budgetMu_);
    ULONGLONG sec = GetTickCount64() / 1000;
    if (sec != budgetSecond_) { budgetSecond_ = sec; budgetBytes_ = 0; budgetOps_ = 0; }
    if (budgetOps_ >= opt_.opsPerSecond || budgetBytes_ + bytes > opt_.bytesPerSecond) return false;
    budgetOps_++;
    budgetBytes_ += bytes;
    return true;
}

HANDLE ContentReconstructor::Open(const std::wstring& ntPath, uint32_t& result) {
    std::wstring p = NtPathToWin32(ntPath);
    // Look before opening: attributes never trigger a cloud download.
    DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) { result = kSkip; return nullptr; }
        if (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE)) {
            result = TGC_CR_NOT_LOCAL;                   // reading would download it from the cloud provider
            return nullptr;
        }
    }
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;   // never block the owner
    const DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;                               // + SeBackupPrivilege: DACL-independent
    // FILE_WRITE_ATTRIBUTES only so SetFileTime can stop this read from updating last-access time.
    HANDLE h = CreateFileW(p.c_str(), FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, share, nullptr,
                           OPEN_EXISTING, flags, nullptr);
    bool canKeepAtime = h != INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED)
        h = CreateFileW(p.c_str(), FILE_READ_DATA | FILE_READ_ATTRIBUTES, share, nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        result = (e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION) ? TGC_CR_SHARING
               : (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND || e == ERROR_DELETE_PENDING) ? TGC_CR_GONE
               : e == ERROR_ACCESS_DENIED ? TGC_CR_ACCESS : TGC_CR_IO_ERROR;
        return nullptr;
    }
    if (canKeepAtime) {
        FILETIME keep{ 0xFFFFFFFF, 0xFFFFFFFF };     // "do not update last-access through this handle"
        SetFileTime(h, nullptr, &keep, nullptr);
    }
    FILE_IO_PRIORITY_HINT_INFO prio{ IoPriorityHintVeryLow };
    SetFileInformationByHandle(h, FileIoPriorityHintInfo, &prio, sizeof(prio));
    FILE_BASIC_INFO bi{};
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi)) && (bi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        CloseHandle(h);
        result = kSkip;
        return nullptr;
    }
    result = TGC_CR_OK;
    return h;
}

void ContentReconstructor::Emit(const ContentJob& j, uint32_t method, uint32_t result, int64_t offset, uint64_t opLength,
                                int64_t lastWrite, const uint8_t* data, uint32_t len, const uint8_t* sha) {
    if (result == kSkip) return;
    std::vector<uint8_t> out;
    RecordBuilder b(out);
    auto* c = b.Begin<TGC_CONTENT>(TGC_EV_CONTENT, j.pid, j.tid, j.ts);
    c->H.Flags |= TGC_EVF_SRC_ETW | TGC_EVF_RECONSTRUCTED |
                  ((result != TGC_CR_OK && result != TGC_CR_CHANGED && result != TGC_CR_DUPLICATE) ? TGC_EVF_DATA_UNAVAILABLE : 0);
    c->RefSequence = j.refSeq;
    c->ObjectKey = j.fileKey;
    c->Offset = offset;
    c->OpLength = opLength;
    c->Method = method;
    c->Result = result;
    c->LastWriteTime = lastWrite;
    if (sha) memcpy(c->Sha256, sha, 32);
    b.VarW(TGC_OFS(TGC_CONTENT, Name), j.path);
    if (data && len) b.Var(TGC_OFS(TGC_CONTENT, Data), data, len);
    b.End();
    sink_.Append(out);
    if (result == TGC_CR_OK || result == TGC_CR_CHANGED || result == TGC_CR_DUPLICATE) captured++; else unavailable++;
}

// One result for the job and for every identical read coalesced into it (those get DUPLICATE
// with the same hash when bytes were captured, else the same failure reason).
void ContentReconstructor::EmitRead(const ContentJob& j, uint32_t result, int64_t lastWrite, const uint8_t* data,
                                    uint32_t len, const uint8_t* sha) {
    Emit(j, TGC_CM_READ_REREAD, result, j.offset, j.length, lastWrite, data, len, sha);
    const bool gotBytes = result == TGC_CR_OK || result == TGC_CR_CHANGED || result == TGC_CR_DUPLICATE;
    for (const auto& [ref, tid] : j.alsoFor) {
        ContentJob other = j;
        other.refSeq = ref;
        other.tid = tid;
        other.alsoFor.clear();
        Emit(other, TGC_CM_READ_REREAD, gotBytes ? TGC_CR_DUPLICATE : result, j.offset, j.length, lastWrite, nullptr, 0, gotBytes ? sha : nullptr);
    }
}

void ContentReconstructor::DoRead(const ContentJob& j) {
    const uint32_t want = std::min(j.length, opt_.readBytes);
    if (!want) return;
    if (!TakeBudget(want)) { EmitRead(j, TGC_CR_BUDGET, 0, nullptr, 0, nullptr); return; }
    uint32_t result;
    HANDLE h = Open(j.path, result);
    if (!h) { EmitRead(j, result, 0, nullptr, 0, nullptr); return; }
    FILE_BASIC_INFO bi{};
    GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi));
    const int64_t lastWrite = bi.LastWriteTime.QuadPart;

    // The same range of an unchanged file (DLLs, fonts, config read over and over): send the
    // hash of the earlier capture instead of the bytes again.
    std::wstring lower = ToLower(j.path);
    uint64_t key = Fnv(1469598103934665603ull, lower.data(), lower.size() * 2);
    key = Fnv(key, &j.offset, 8);
    key = Fnv(key, &want, 4);
    key = Fnv(key, &lastWrite, 8);
    {
        std::lock_guard lk(dedupMu_);
        auto it = seen_.find(key);
        if (it != seen_.end()) {
            CloseHandle(h);
            std::array<uint8_t, 32> sha = it->second;
            EmitRead(j, TGC_CR_DUPLICATE, lastWrite, nullptr, 0, sha.data());
            return;
        }
    }

    std::vector<uint8_t> buf(want);
    uint32_t got = 0;
    uint32_t fail = TGC_CR_IO_ERROR;
    bool ok = ReadAt(h, j.offset, buf.data(), want, got, &fail);
    CloseHandle(h);
    if (!ok) { EmitRead(j, fail, lastWrite, nullptr, 0, nullptr); return; }
    bytesRead += got;
    uint8_t sha[32];
    HashOf(buf.data(), got, sha);
    {
        std::lock_guard lk(dedupMu_);
        std::array<uint8_t, 32> a;
        memcpy(a.data(), sha, 32);
        if (seen_.emplace(key, a).second) seenOrder_.push_back(key);
        while (seenOrder_.size() > 100000) { seen_.erase(seenOrder_.front()); seenOrder_.pop_front(); }
    }
    // Modified after the read happened: what we got may not be what the process read.
    uint32_t r = lastWrite > j.ts ? TGC_CR_CHANGED : TGC_CR_OK;
    EmitRead(j, r, lastWrite, buf.data(), got, sha);
}

void ContentReconstructor::DoClose(const ContentJob& j) {
    uint32_t result;
    if (!TakeBudget(opt_.writeBytesPerClose)) { Emit(j, TGC_CM_WRITE_AT_CLOSE, TGC_CR_BUDGET, 0, 0, 0, nullptr, 0, nullptr); return; }
    HANDLE h = Open(j.path, result);
    if (!h) { Emit(j, TGC_CM_WRITE_AT_CLOSE, result, 0, 0, 0, nullptr, 0, nullptr); return; }
    FILE_BASIC_INFO bi{};
    GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi));
    const int64_t lastWrite = bi.LastWriteTime.QuadPart;
    LARGE_INTEGER size{};
    GetFileSizeEx(h, &size);

    // 1. The written ranges, as they are on disk now (normally exactly what was written).
    uint32_t budget = opt_.writeBytesPerClose;
    std::vector<uint8_t> buf;
    for (const auto& [off, len] : j.extents) {
        if (!budget) break;
        if (off < 0) continue;                       // append-to-end markers carry no position
        uint32_t want = std::min({ len, opt_.extentBytes, budget });
        buf.resize(want);
        uint32_t got = 0;
        if (!ReadAt(h, off, buf.data(), want, got)) continue;
        budget -= std::min(budget, got);
        bytesRead += got;
        uint8_t sha[32];
        HashOf(buf.data(), got, sha);
        uint32_t r = got < std::min(len, opt_.extentBytes) ? TGC_CR_CHANGED : TGC_CR_OK;   // truncated since
        Emit(j, TGC_CM_WRITE_AT_CLOSE, r, off, len, lastWrite, buf.data(), got, sha);
    }

    // 2. Whole-file SHA-256: ties the content to threat intelligence and to later executions.
    if ((uint64_t)size.QuadPart > opt_.hashMaxBytes) {
        Emit(j, TGC_CM_FILE_HASH, TGC_CR_TOO_LARGE, 0, size.QuadPart, lastWrite, nullptr, 0, nullptr);
    } else if (!TakeBudget(size.QuadPart)) {
        Emit(j, TGC_CM_FILE_HASH, TGC_CR_BUDGET, 0, size.QuadPart, lastWrite, nullptr, 0, nullptr);
    } else {
        Sha256 hash;
        buf.resize(1 << 20);
        int64_t off = 0;
        bool ok = true;
        while (off < size.QuadPart) {
            uint32_t got = 0;
            if (!ReadAt(h, off, buf.data(), (uint32_t)buf.size(), got)) { ok = false; break; }
            if (!got) break;
            hash.Add(buf.data(), got);
            off += got;
        }
        bytesRead += off;
        uint8_t sha[32];
        if (ok && hash.Done(sha)) Emit(j, TGC_CM_FILE_HASH, TGC_CR_OK, 0, off, lastWrite, nullptr, 0, sha);
        else Emit(j, TGC_CM_FILE_HASH, TGC_CR_IO_ERROR, 0, size.QuadPart, lastWrite, nullptr, 0, nullptr);
    }
    CloseHandle(h);
}

} // namespace tgc
