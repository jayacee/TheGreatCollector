// spool.cpp - see spool.h.
#include "spool.h"
#include <sddl.h>
#include <wincrypt.h>
#include <algorithm>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace tgc {
namespace {

constexpr uint64_t kSegmentBytes = 64ull << 20;
constexpr char kAad[] = "TGCSPOOL1";
const DATA_BLOB kEntropy{ 12, (BYTE*)"TGC-spool-v1" };

bool WriteAll(HANDLE h, const void* p, DWORD n) {
    DWORD w = 0;
    return WriteFile(h, p, n, &w, nullptr) && w == n;
}
bool ReadAll(HANDLE h, void* p, DWORD n) {
    DWORD r = 0;
    return ReadFile(h, p, n, &r, nullptr) && r == n;
}

void Aad(uint32_t len, uint8_t out[13]) {
    memcpy(out, kAad, 9);
    memcpy(out + 9, &len, 4);
}

} // namespace

Spool::~Spool() {
    CloseSegment();
    if (key_) BCryptDestroyKey(key_);
}

bool Spool::LoadOrCreateKey(std::wstring& err) {
    std::wstring path = dir_ + L"\\spool.key";
    std::vector<uint8_t> raw;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD size = GetFileSize(h, nullptr);
        if (size && size < 4096) { raw.resize(size); if (!ReadAll(h, raw.data(), size)) raw.clear(); }
        CloseHandle(h);
    }
    uint8_t key[32];
    bool have = false;
    if (!raw.empty()) {
        DATA_BLOB in{ (DWORD)raw.size(), raw.data() }, out{};
        DATA_BLOB ent = kEntropy;
        if (CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out) && out.cbData == 32) {
            memcpy(key, out.pbData, 32);
            have = true;
        }
        if (out.pbData) { SecureZeroMemory(out.pbData, out.cbData); LocalFree(out.pbData); }
        if (!have) Log(L"spool: existing key could not be unprotected; starting a new spool key (old segments unreadable)");
    }
    if (!have) {
        if (BCryptGenRandom(nullptr, key, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) { err = L"spool key generation"; return false; }
        // No CRYPTPROTECT_LOCAL_MACHINE: protected with the SYSTEM account's own DPAPI key.
        DATA_BLOB in{ 32, key }, out{};
        DATA_BLOB ent = kEntropy;
        if (!CryptProtectData(&in, L"TheGreatCollector spool", &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
            err = L"spool key DPAPI protect failed";
            return false;
        }
        h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        bool ok = h != INVALID_HANDLE_VALUE && WriteAll(h, out.pbData, out.cbData);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        LocalFree(out.pbData);
        if (!ok) { err = L"spool key write failed"; return false; }
        // Segments written with an older key can no longer be read: remove them.
        for (const auto& s : Segments()) DeleteFileW(s.c_str());
    }
    NTSTATUS st = BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &key_, nullptr, 0, key, 32, 0);
    SecureZeroMemory(key, sizeof(key));
    if (st < 0) { err = L"spool AES key"; key_ = nullptr; return false; }
    return true;
}

bool Spool::Open(const std::wstring& dir, uint64_t maxBytes, std::wstring& err) {
    dir_ = dir;
    maxBytes_ = maxBytes;
    // SYSTEM plus the account running the spool (the service runs as SYSTEM, so in production
    // that is SYSTEM alone; a test harness running as a user can still reach its own spool).
    std::wstring sddl = L"D:P(A;OICI;FA;;;SY)";
    HANDLE tok;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        uint8_t buf[256];
        DWORD len = 0;
        LPWSTR sidStr = nullptr;
        if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &sidStr)) {
            if (wcscmp(sidStr, L"S-1-5-18") != 0) sddl += L"(A;OICI;FA;;;" + std::wstring(sidStr) + L")";
            LocalFree(sidStr);
        }
        CloseHandle(tok);
    }
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{ sizeof(sa) };
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) sa.lpSecurityDescriptor = sd;
    if (!CreateDirectoryW(dir_.c_str(), sd ? &sa : nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        if (sd) LocalFree(sd);
        err = L"cannot create " + dir_;
        return false;
    }
    if (sd) LocalFree(sd);
    if (!LoadOrCreateKey(err)) return false;
    uint64_t total = 0;
    for (const auto& s : Segments()) {
        WIN32_FILE_ATTRIBUTE_DATA a{};
        if (GetFileAttributesExW(s.c_str(), GetFileExInfoStandard, &a)) total += ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    }
    bytesOnDisk = total;
    if (total) Log(L"spool: %llu bytes waiting from before this start", total);
    return true;
}

std::vector<std::wstring> Spool::Segments() {
    std::vector<std::wstring> r;
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir_ + L"\\tgcspool-*.bin").c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return r;
    do r.push_back(dir_ + L"\\" + fd.cFileName); while (FindNextFileW(f, &fd));
    FindClose(f);
    std::sort(r.begin(), r.end());            // names are FILETIME hex: lexical = chronological
    return r;
}

bool Spool::OpenSegment() {
    wchar_t name[64];
    swprintf_s(name, L"\\tgcspool-%016llx.bin", (unsigned long long)NowFileTime());
    segPath_ = dir_ + name;
    seg_ = CreateFileW(segPath_.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    segBytes_ = 0;
    return seg_ != INVALID_HANDLE_VALUE;
}

void Spool::CloseSegment() {
    if (seg_ != INVALID_HANDLE_VALUE) { CloseHandle(seg_); seg_ = INVALID_HANDLE_VALUE; }
    segPath_.clear();
}

void Spool::EnforceCap() {
    if (bytesOnDisk <= maxBytes_) return;
    for (const auto& s : Segments()) {
        if (bytesOnDisk <= maxBytes_ || s == segPath_) break;
        if (s == reading_) continue;             // being replayed right now: drop the next oldest instead
        WIN32_FILE_ATTRIBUTE_DATA a{};
        uint64_t size = GetFileAttributesExW(s.c_str(), GetFileExInfoStandard, &a) ? (((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow) : 0;
        if (DeleteFileW(s.c_str())) {
            bytesOnDisk -= std::min<uint64_t>(bytesOnDisk, size);
            bytesDropped += size;
            Log(L"spool: size cap reached, dropped oldest segment (%llu bytes)", size);
        }
    }
}

bool Spool::Append(const std::vector<uint8_t>& batch) {
    if (!key_ || batch.empty() || batch.size() > TGC_MAX_FRAME) return false;
    std::lock_guard lk(mu_);
    if (seg_ == INVALID_HANDLE_VALUE || segBytes_ >= kSegmentBytes) {
        CloseSegment();
        if (!OpenSegment()) return false;
    }
    const uint32_t len = (uint32_t)batch.size();
    uint8_t nonce[12], tag[16], aad[13];
    BCryptGenRandom(nullptr, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    Aad(len, aad);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
    BCRYPT_INIT_AUTH_MODE_INFO(ai);
    ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
    ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
    ai.pbTag = tag; ai.cbTag = sizeof(tag);
    std::vector<uint8_t> cipher(len);
    ULONG outLen = 0;
    if (BCryptEncrypt(key_, (PUCHAR)batch.data(), len, &ai, nullptr, 0, cipher.data(), len, &outLen, 0) < 0) return false;
    bool ok = WriteAll(seg_, &len, 4) && WriteAll(seg_, nonce, 12) && WriteAll(seg_, tag, 16) && WriteAll(seg_, cipher.data(), len);
    if (!ok) { CloseSegment(); return false; }
    segBytes_ += 32 + len;
    bytesOnDisk += 32 + len;
    batchesWritten++;
    EnforceCap();
    return true;
}

size_t Spool::Drain(const std::function<bool(const uint8_t*, size_t)>& send) {
    if (!key_) return 0;
    size_t n = 0;
    std::vector<uint8_t> cipher, plain;
    for (;;) {
        std::wstring s;
        {
            std::lock_guard lk(mu_);
            auto segs = Segments();
            if (segs.empty()) break;
            s = segs.front();
            if (s == segPath_) CloseSegment();  // only the segment being written is left: make it replayable
            reading_ = s;
        }
        HANDLE h = CreateFileW(s.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            // Keep it for inspection, but out of the replay set (it would block every later segment).
            Log(L"spool: cannot open %s (error %lu); set aside as .bad", s.c_str(), GetLastError());
            std::lock_guard lk(mu_);
            reading_.clear();
            if (!MoveFileExW(s.c_str(), (s + L".bad").c_str(), MOVEFILE_REPLACE_EXISTING)) break;
            continue;
        }
        WIN32_FILE_ATTRIBUTE_DATA a{};
        uint64_t size = GetFileAttributesExW(s.c_str(), GetFileExInfoStandard, &a) ? (((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow) : 0;
        bool consumerGone = false;
        for (;;) {
            uint32_t len;
            uint8_t nonce[12], tag[16], aad[13];
            if (!ReadAll(h, &len, 4)) break;                         // end of segment
            if (len == 0 || len > TGC_MAX_FRAME || !ReadAll(h, nonce, 12) || !ReadAll(h, tag, 16)) { Log(L"spool: malformed record in %s", s.c_str()); break; }
            cipher.resize(len);
            plain.resize(len);
            if (!ReadAll(h, cipher.data(), len)) { Log(L"spool: truncated record in %s", s.c_str()); break; }
            Aad(len, aad);
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
            BCRYPT_INIT_AUTH_MODE_INFO(ai);
            ai.pbNonce = nonce; ai.cbNonce = 12;
            ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
            ai.pbTag = tag; ai.cbTag = 16;
            ULONG outLen = 0;
            if (BCryptDecrypt(key_, cipher.data(), len, &ai, nullptr, 0, plain.data(), len, &outLen, 0) < 0) {
                Log(L"spool: AUTHENTICATION FAILED in %s: segment tampered or corrupted, rest of it discarded", s.c_str());
                break;
            }
            if (!send(plain.data(), len)) { consumerGone = true; break; }
            n++;
            batchesReplayed++;
        }
        CloseHandle(h);
        std::lock_guard lk(mu_);
        reading_.clear();
        if (consumerGone) break;               // keep this segment (some batches will be sent twice: Sequence de-duplicates)
        DeleteFileW(s.c_str());
        bytesOnDisk -= std::min<uint64_t>(bytesOnDisk, size);
    }
    if (n) Log(L"spool: replayed %zu batches", n);
    return n;
}

bool Spool::Empty() {
    if (!key_) return true;
    std::lock_guard lk(mu_);
    return Segments().empty();
}

} // namespace tgc
