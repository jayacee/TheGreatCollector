// phase2_selftest.cpp - checks the parts of phase 2 that need no elevation:
//   * Spool: round trip, persistence across instances (DPAPI key reload), tamper detection
//   * ContentReconstructor: eligibility rules, read re-read, de-duplication, written range at
//     close and the whole-file SHA-256
// Build: tests\build-tests.ps1. Run: phase2_selftest.exe <empty scratch directory>
#include "../service/content.h"
#include "../service/packet_capture.h"
#include "../service/spool.h"
#include <cstdarg>
#include <cstdio>

namespace tgc {
void Log(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fwprintf(stdout, L"    log: ");
    vfwprintf(stdout, fmt, ap);
    fwprintf(stdout, L"\n");
    va_end(ap);
}
} // namespace tgc

using namespace tgc;

static int gFailures = 0;
static void Check(bool ok, const wchar_t* what) {
    wprintf(L"  [%s] %s\n", ok ? L"PASS" : L"FAIL", what);
    if (!ok) gFailures++;
}

struct Collector : IBatchConsumer {
    std::mutex mu;
    std::vector<uint8_t> all;
    void Publish(Batch b) override { std::lock_guard lk(mu); all.insert(all.end(), b->begin(), b->end()); }
    std::vector<const TGC_CONTENT*> Contents() {
        std::vector<const TGC_CONTENT*> r;
        for (size_t off = 0; off + sizeof(TGC_EVENT_HEADER) <= all.size();) {
            auto* h = reinterpret_cast<const TGC_EVENT_HEADER*>(all.data() + off);
            if (h->Size < sizeof(TGC_EVENT_HEADER) || off + h->Size > all.size()) break;
            if (h->Type == TGC_EV_CONTENT && h->Size >= sizeof(TGC_CONTENT)) r.push_back(reinterpret_cast<const TGC_CONTENT*>(h));
            off += h->Size;
        }
        return r;
    }
};

static std::vector<uint8_t> Batch_(size_t n, uint8_t seed) {
    std::vector<uint8_t> b(n);
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(seed * 31 + i);
    return b;
}

static void TestSpool(const std::wstring& dir) {
    wprintf(L"Spool\n");
    std::wstring sd = dir + L"\\spool";
    std::wstring err;
    {
        Spool s;
        bool opened = s.Open(sd, 1ull << 30, err);
        if (!opened) wprintf(L"    open error: %s\n", err.c_str());
        Check(opened, L"open creates directory and DPAPI-protected key");
        bool all = true;
        for (int i = 0; i < 100; i++) all &= s.Append(Batch_(1000 + i, (uint8_t)i));
        Check(all, L"append 100 batches");
        int i = 0;
        bool same = true;
        size_t n = s.Drain([&](const uint8_t* p, size_t len) {
            auto want = Batch_(1000 + i, (uint8_t)i);
            same &= len == want.size() && memcmp(p, want.data(), len) == 0;
            i++;
            return true;
        });
        Check(n == 100 && same, L"drain replays all 100 batches in order, byte-exact");
        Check(s.Drain([](const uint8_t*, size_t) { return true; }) == 0, L"segments are deleted after replay");
        for (int k = 0; k < 10; k++) s.Append(Batch_(500, (uint8_t)(200 + k)));
    }
    {
        Spool s;
        Check(s.Open(sd, 1ull << 30, err), L"reopen (new instance) reloads the same key");
        Check(s.bytesOnDisk > 0, L"reopen sees the bytes left on disk");
        size_t n = s.Drain([](const uint8_t*, size_t) { return true; });
        Check(n == 10, L"batches written by the previous instance replay after restart");
        // stop mid-replay: the rest must stay for the next consumer
        for (int k = 0; k < 5; k++) s.Append(Batch_(300, (uint8_t)k));
        int sent = 0;
        size_t first = s.Drain([&](const uint8_t*, size_t) { return ++sent < 3; });
        size_t second = s.Drain([](const uint8_t*, size_t) { return true; });
        Check(first == 2 && second == 5, L"consumer lost mid-replay: segment kept, replayed again next time");
        for (int k = 0; k < 5; k++) s.Append(Batch_(400, (uint8_t)k));
    }
    // tamper: flip one ciphertext byte in the 3rd record of the remaining segment
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((sd + L"\\tgcspool-*.bin").c_str(), &fd);
    bool tampered = false;
    if (f != INVALID_HANDLE_VALUE) {
        std::wstring seg = sd + L"\\" + fd.cFileName;
        FindClose(f);
        HANDLE h = CreateFileW(seg.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LONG pos = 2 * (32 + 400) + 32 + 10;               // record 3, ciphertext byte 10
            SetFilePointer(h, pos, nullptr, FILE_BEGIN);
            uint8_t b = 0;
            DWORD n = 0;
            ReadFile(h, &b, 1, &n, nullptr);
            b ^= 0x01;
            SetFilePointer(h, pos, nullptr, FILE_BEGIN);
            tampered = WriteFile(h, &b, 1, &n, nullptr) != 0;
            CloseHandle(h);
        }
    }
    {
        Spool s;
        s.Open(sd, 1ull << 30, err);
        size_t n = s.Drain([](const uint8_t*, size_t) { return true; });
        Check(tampered && n == 2, L"a modified record fails authentication: replay stops before it");
    }
    {
        // Batches spooled while a replay is running (the pipe server keeps spooling live data
        // until the consumer has caught up) land behind the backlog and come out in the same
        // replay. The old Drain held the lock throughout, so this Append would have blocked.
        Spool s;
        s.Open(dir + L"\\spool2", 1ull << 30, err);
        for (int k = 0; k < 5; k++) s.Append(Batch_(600, (uint8_t)k));
        Check(!s.Empty(), L"Empty() is false with a backlog");
        std::vector<int> order;
        size_t n = s.Drain([&](const uint8_t* p, size_t) {
            order.push_back(p[0]);
            if (order.size() == 2) for (int k = 0; k < 3; k++) s.Append(Batch_(600, (uint8_t)(50 + k)));
            return true;
        });
        bool inOrder = order.size() == 8;
        for (int k = 0; inOrder && k < 8; k++) inOrder = order[k] == (uint8_t)((k < 5 ? k : 50 + (k - 5)) * 31);   // Batch_ byte 0 = seed*31
        Check(n == 8 && inOrder, L"batches appended during a replay follow the backlog in the same replay, in order");
        Check(s.Empty(), L"Empty() is true once the replay has caught up");
    }
}

static std::wstring NtPathOf(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS /* required to open directories */, nullptr);
    wchar_t buf[1024] = {};
    DWORD n = GetFinalPathNameByHandleW(h, buf, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
    CloseHandle(h);
    return std::wstring(buf, n);
}

static void TestContent(const std::wstring& dir) {
    wprintf(L"Content\n");
    Check(!ContentReconstructor::Eligible(L"\\Device\\NamedPipe\\foo"), L"named pipes are never read back");
    Check(!ContentReconstructor::Eligible(L"\\Device\\Mup\\server\\share\\x.txt"), L"network shares are never read back");
    Check(!ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\$Extend\\$UsnJrnl:$J"), L"NTFS metafiles are excluded");
    Check(!ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\ProgramData\\TheGreatCollector\\spool\\x"), L"the collector's own files are excluded");
    Check(!ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\pagefile.sys"), L"page file excluded");
    Check(ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\Users\\a\\doc.txt"), L"ordinary local file is eligible");
    Check(!ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\Windows\\System32\\x.dll:WofCompressedData"),
          L"WOF compression backing stream is excluded");
    Check(ContentReconstructor::Eligible(L"\\Device\\HarddiskVolume3\\Users\\a\\dl.exe:Zone.Identifier"),
          L"other alternate data streams (Zone.Identifier) stay eligible");

    std::wstring file = dir + L"\\content-test.txt";
    const char text[] = "TGC-SELFTEST-CONTENT\r\n";
    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD n = 0;
    WriteFile(h, text, 22, &n, nullptr);
    CloseHandle(h);
    std::wstring nt = NtPathOf(file);
    Check(nt.rfind(L"\\Device\\HarddiskVolume", 0) == 0, L"NT path of the test file resolved");

    Collector col;
    BatchingSink sink(col);
    ContentReconstructor cr(sink, ContentOptions{});
    cr.Start(1);
    int64_t now = NowFileTime() + 10'000'000;                       // operation "after" the write: result OK
    ContentJob r1; r1.kind = ContentJob::Read; r1.pid = 1; r1.ts = now; r1.refSeq = 11; r1.path = nt; r1.offset = 0; r1.length = 22;
    ContentJob r2 = r1; r2.refSeq = 12;
    ContentJob c1; c1.kind = ContentJob::Close; c1.pid = 1; c1.ts = now; c1.refSeq = 13; c1.path = nt; c1.extents = { { 0, 22 } };
    cr.Submit(std::move(r1));
    Sleep(300);
    cr.Submit(std::move(r2));
    cr.Submit(std::move(c1));
    Sleep(1500);
    cr.Stop();
    sink.Stop();

    const TGC_CONTENT *read1 = nullptr, *read2 = nullptr, *atClose = nullptr, *hash = nullptr;
    for (auto* c : col.Contents()) {
        if (c->RefSequence == 11) read1 = c;
        if (c->RefSequence == 12) read2 = c;
        if (c->RefSequence == 13 && c->Method == TGC_CM_WRITE_AT_CLOSE) atClose = c;
        if (c->RefSequence == 13 && c->Method == TGC_CM_FILE_HASH) hash = c;
    }
    auto data = [](const TGC_CONTENT* c) {
        const uint8_t* b = reinterpret_cast<const uint8_t*>(c);
        return std::string(reinterpret_cast<const char*>(b + c->Data.Offset), c->Data.Length);
    };
    Check(read1 && read1->Result == TGC_CR_OK && data(read1) == std::string(text, 22), L"read re-read returns the exact bytes");
    Check(read2 && read2->Result == TGC_CR_DUPLICATE && read2->Data.Length == 0 && memcmp(read2->Sha256, read1 ? read1->Sha256 : nullptr, 32) == 0,
          L"same range again: DUPLICATE with the earlier hash, no bytes");
    Check(atClose && atClose->Result == TGC_CR_OK && data(atClose) == std::string(text, 22), L"written range captured at close");
    uint8_t want[32] = {};
    {
        BCRYPT_HASH_HANDLE hh = nullptr;
        BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hh, nullptr, 0, nullptr, 0, 0);
        BCryptHashData(hh, (PUCHAR)text, 22, 0);
        BCryptFinishHash(hh, want, 32, 0);
        BCryptDestroyHash(hh);
    }
    Check(hash && hash->Result == TGC_CR_OK && hash->OpLength == 22 && memcmp(hash->Sha256, want, 32) == 0, L"whole-file SHA-256 matches");
    Check(read1 && read1->H.Flags & TGC_EVF_RECONSTRUCTED, L"content records are marked RECONSTRUCTED");

    // gone: deleted before the read-back
    DeleteFileW(file.c_str());
    Collector col2;
    BatchingSink sink2(col2);
    ContentReconstructor cr2(sink2, ContentOptions{});
    cr2.Start(1);
    ContentJob r3; r3.kind = ContentJob::Read; r3.pid = 1; r3.ts = now; r3.refSeq = 21; r3.path = nt; r3.offset = 0; r3.length = 22;
    cr2.Submit(std::move(r3));
    Sleep(800);
    cr2.Stop();
    sink2.Stop();
    auto cs = col2.Contents();
    Check(cs.size() == 1 && cs[0]->Result == TGC_CR_GONE && (cs[0]->H.Flags & TGC_EVF_DATA_UNAVAILABLE), L"deleted file: GONE + DATA_UNAVAILABLE, no bytes");

    // a "read" reported on a directory: nothing to capture and nothing emitted
    Collector col3;
    BatchingSink sink3(col3);
    ContentReconstructor cr3(sink3, ContentOptions{});
    cr3.Start(1);
    ContentJob r4; r4.kind = ContentJob::Read; r4.pid = 1; r4.ts = now; r4.refSeq = 31; r4.path = NtPathOf(dir); r4.offset = 0; r4.length = 4096;
    cr3.Submit(std::move(r4));
    Sleep(800);
    cr3.Stop();
    sink3.Stop();
    Check(col3.Contents().empty(), L"directory: skipped silently (no failure record)");
}

// ---- packet parser: hand-built frames ---------------------------------------------------------
static void Put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x); }

static std::vector<uint8_t> Ipv4(uint8_t proto, const uint8_t src[4], const uint8_t dst[4], const std::vector<uint8_t>& l4) {
    std::vector<uint8_t> v = { 0x45, 0x00 };
    Put16(v, (uint16_t)(20 + l4.size()));
    v.insert(v.end(), { 0x12, 0x34, 0x40, 0x00, 64, proto, 0, 0 });
    v.insert(v.end(), src, src + 4);
    v.insert(v.end(), dst, dst + 4);
    v.insert(v.end(), l4.begin(), l4.end());
    return v;
}
static std::vector<uint8_t> Udp(uint16_t sp, uint16_t dp, const std::string& payload) {
    std::vector<uint8_t> v;
    Put16(v, sp); Put16(v, dp); Put16(v, (uint16_t)(8 + payload.size())); Put16(v, 0);
    v.insert(v.end(), payload.begin(), payload.end());
    return v;
}
static std::vector<uint8_t> Tcp(uint16_t sp, uint16_t dp, const std::string& payload) {
    std::vector<uint8_t> v;
    Put16(v, sp); Put16(v, dp);
    v.insert(v.end(), { 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0 });   // data offset 5 words
    v.insert(v.end(), payload.begin(), payload.end());
    return v;
}

static void TestPacketParser() {
    wprintf(L"Packet parser\n");
    const uint8_t a[4] = { 192, 168, 68, 58 }, b[4] = { 8, 8, 8, 8 };
    PacketCapture::Pkt p;

    std::vector<uint8_t> eth(12, 0x11);
    Put16(eth, 0x0800);
    auto ip = Ipv4(17, a, b, Udp(53000, 53, "tgc-selftest-probe"));
    eth.insert(eth.end(), ip.begin(), ip.end());
    eth.insert(eth.end(), 6, 0);                                   // Ethernet padding must not count as payload
    bool ok = PacketCapture::ParseFrame(eth.data(), eth.size(), 512, p);
    Check(ok && p.t.AddressFamily == 2 && p.t.Protocol == 17 && p.t.LocalPort == 53000 && p.t.RemotePort == 53 &&
          memcmp(p.t.LocalAddress, a, 4) == 0 && memcmp(p.t.RemoteAddress, b, 4) == 0, L"Ethernet/IPv4/UDP: tuple");
    Check(ok && p.payloadLen == 18 && std::string(p.payload.begin(), p.payload.end()) == "tgc-selftest-probe", L"Ethernet/IPv4/UDP: payload exact, padding ignored");

    // Native 802.11 QoS data frame (ToDS) + LLC/SNAP + IPv4/TCP
    std::vector<uint8_t> w = { 0x88, 0x01, 0, 0 };
    w.insert(w.end(), 18, 0x22);                                   // 3 addresses
    w.insert(w.end(), { 0x10, 0x00, 0x00, 0x00 });                 // sequence control + QoS control
    w.insert(w.end(), { 0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00 });
    auto ip2 = Ipv4(6, a, b, Tcp(56000, 443, "GET / HTTP/1.1"));
    w.insert(w.end(), ip2.begin(), ip2.end());
    ok = PacketCapture::ParseFrame(w.data(), w.size(), 512, p);
    Check(ok && p.t.Protocol == 6 && p.t.LocalPort == 56000 && p.t.RemotePort == 443 &&
          std::string(p.payload.begin(), p.payload.end()) == "GET / HTTP/1.1", L"native 802.11 QoS data + SNAP + IPv4/TCP");

    // 802.11 QoS-Null (no payload) and ARP: not IP traffic
    std::vector<uint8_t> qnull = { 0xC8, 0x01, 0, 0 };
    qnull.insert(qnull.end(), 40, 0);
    Check(!PacketCapture::ParseFrame(qnull.data(), qnull.size(), 512, p), L"802.11 QoS-Null rejected");
    std::vector<uint8_t> arp(12, 0x11);
    Put16(arp, 0x0806);
    arp.insert(arp.end(), 28, 0);
    Check(!PacketCapture::ParseFrame(arp.data(), arp.size(), 512, p), L"ARP rejected");

    // 802.1Q-tagged IPv6/UDP, snap length applied
    std::vector<uint8_t> v6(12, 0x11);
    Put16(v6, 0x8100); Put16(v6, 0x0005); Put16(v6, 0x86DD);
    std::string big(600, 'x');
    auto udp6 = Udp(5353, 5353, big);
    v6.insert(v6.end(), { 0x60, 0, 0, 0 });
    Put16(v6, (uint16_t)udp6.size());
    v6.insert(v6.end(), { 17, 255 });
    v6.insert(v6.end(), 16, 0xfe);
    v6.insert(v6.end(), 16, 0xff);
    v6.insert(v6.end(), udp6.begin(), udp6.end());
    ok = PacketCapture::ParseFrame(v6.data(), v6.size(), 512, p);
    Check(ok && p.t.AddressFamily == 23 && p.payloadLen == 600 && p.payload.size() == 512, L"VLAN + IPv6/UDP, payload cut to the snap length");
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { fwprintf(stderr, L"usage: phase2_selftest <empty scratch dir>\n"); return 2; }
    std::wstring dir = argv[1];
    CreateDirectoryW(dir.c_str(), nullptr);
    TestSpool(dir);
    TestContent(dir);
    TestPacketParser();
    wprintf(L"\n%s (%d failure%s)\n", gFailures ? L"FAILED" : L"ALL PASSED", gFailures, gFailures == 1 ? L"" : L"s");
    return gFailures ? 1 : 0;
}
