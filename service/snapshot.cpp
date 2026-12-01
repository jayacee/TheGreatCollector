// snapshot.cpp
#include "snapshot.h"
#include "enrichment.h"
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winternl.h>
#include <unordered_map>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ntdll.lib")

namespace tgc {
namespace {

// ---- ntdll definitions not in the public SDK ------------------------------------
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kObjectNameInformation = 1;
constexpr ULONG kObjectTypeInformation = 2;
constexpr ULONG kProcessCommandLineInformation = 60;
constexpr NTSTATUS kStatusInfoLengthMismatch = (NTSTATUS)0xC0000004L;

struct HANDLE_ENTRY_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};
struct HANDLE_INFO_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    HANDLE_ENTRY_EX Handles[1];
};

using NtQueryObject_t = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
NtQueryObject_t NtQueryObjectFn() {
    static auto fn = (NtQueryObject_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject");
    return fn;
}

std::wstring QueryObjectString(HANDLE h, ULONG cls) {
    alignas(8) uint8_t buf[4096];
    ULONG ret = 0;
    if (NtQueryObjectFn()(h, cls, buf, sizeof(buf), &ret) < 0) return {};
    auto* us = reinterpret_cast<UNICODE_STRING*>(buf);   // OBJECT_NAME_INFORMATION / TYPE_INFORMATION start with it
    if (!us->Buffer || !us->Length) return {};
    return std::wstring(us->Buffer, us->Length / sizeof(wchar_t));
}

// Querying a File object can block forever (synchronous pipe with a pending read).
// Do it on a worker; on timeout abandon the worker (it owns and closes the handle).
class FileNameResolver {
    struct W {
        std::mutex mu;
        HANDLE wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        HANDLE done = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        HANDLE h = nullptr;
        std::wstring name;
        DWORD type = 0;
        bool quit = false;
        ~W() { CloseHandle(wake); CloseHandle(done); }
    };
    std::shared_ptr<W> w_;
    int abandoned_ = 0;

    void Spawn() {
        w_ = std::make_shared<W>();
        std::thread([w = w_] {
            for (;;) {
                WaitForSingleObject(w->wake, INFINITE);
                HANDLE h;
                { std::lock_guard lk(w->mu); if (w->quit) return; h = w->h; }
                DWORD t = GetFileType(h);
                std::wstring n;
                if (t == FILE_TYPE_DISK) {
                    wchar_t buf[1024];
                    DWORD len = GetFinalPathNameByHandleW(h, buf, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_NT);
                    if (len && len < 1024) n.assign(buf, len);
                } else {
                    n = QueryObjectString(h, kObjectNameInformation);
                }
                CloseHandle(h);
                { std::lock_guard lk(w->mu); w->name = std::move(n); w->type = t; }
                SetEvent(w->done);
            }
        }).detach();
    }

public:
    ~FileNameResolver() {
        if (w_) { { std::lock_guard lk(w_->mu); w_->quit = true; } SetEvent(w_->wake); }
    }
    // Takes ownership of `dup`.
    bool Resolve(HANDLE dup, std::wstring& name, DWORD& type) {
        if (abandoned_ >= 8) { CloseHandle(dup); return false; }   // pathological box: stop trying
        if (!w_) Spawn();
        { std::lock_guard lk(w_->mu); w_->h = dup; }
        SetEvent(w_->wake);
        if (WaitForSingleObject(w_->done, 200) != WAIT_OBJECT_0) {
            abandoned_++;
            { std::lock_guard lk(w_->mu); w_->quit = true; }   // exits if it ever unblocks
            w_.reset();
            return false;
        }
        std::lock_guard lk(w_->mu);
        name = std::move(w_->name);
        type = w_->type;
        return true;
    }
};

void FillTuple4(TGC_NET_TUPLE& t, DWORD la, DWORD lp, DWORD ra, DWORD rp, uint8_t proto) {
    t.AddressFamily = 2;
    t.Protocol = proto;
    memcpy(t.LocalAddress, &la, 4);   // already network order
    memcpy(t.RemoteAddress, &ra, 4);
    t.LocalPort = _byteswap_ushort((USHORT)lp);
    t.RemotePort = _byteswap_ushort((USHORT)rp);
}

} // namespace

void Snapshotter::Start() {
    stop_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    th_ = std::thread([this] {
        RunOnce(true);
        while (WaitForSingleObject(stop_, opt_.intervalMinutes * 60u * 1000u) == WAIT_TIMEOUT) RunOnce(false);
    });
}

void Snapshotter::Stop() {
    if (stop_) SetEvent(stop_);
    if (th_.joinable()) th_.join();
    if (stop_) { CloseHandle(stop_); stop_ = nullptr; }
}

void Snapshotter::RunOnce(bool initial) {
    ULONGLONG t0 = GetTickCount64();
    Processes(initial);
    Sockets();
    if (opt_.handles) Handles();
    Log(L"snapshot complete in %llu ms", GetTickCount64() - t0);
}

void Snapshotter::Processes(bool initial) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{ sizeof(pe) };
    for (BOOL more = Process32FirstW(snap, &pe); more; more = Process32NextW(snap, &pe)) {
        if (WaitForSingleObject(stop_, 0) == WAIT_OBJECT_0) break;
        std::vector<uint8_t> out;
        uint32_t pid = pe.th32ProcessID;
        std::wstring image, cmdline;
        int64_t createTime = 0;
        uint32_t il = 0, elevated = 0, session = 0;
        BOOL wow = FALSE;
        std::vector<uint8_t> sid;

        if (HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
            wchar_t buf[1024];
            DWORD n = 1024;
            if (QueryFullProcessImageNameW(hp, PROCESS_NAME_NATIVE, buf, &n)) image.assign(buf, n);
            FILETIME c, e, k, u;
            if (GetProcessTimes(hp, &c, &e, &k, &u)) createTime = (int64_t)(((uint64_t)c.dwHighDateTime << 32) | c.dwLowDateTime);
            IsWow64Process(hp, &wow);

            alignas(8) uint8_t cl[8192];
            ULONG ret = 0;
            if (NtQueryInformationProcess(hp, (PROCESSINFOCLASS)kProcessCommandLineInformation, cl, sizeof(cl), &ret) >= 0) {
                auto* us = reinterpret_cast<UNICODE_STRING*>(cl);
                if (us->Buffer) cmdline.assign(us->Buffer, us->Length / sizeof(wchar_t));
            }
            HANDLE tok = nullptr;
            if (OpenProcessToken(hp, TOKEN_QUERY, &tok)) {
                alignas(8) uint8_t tb[512];
                DWORD cb = 0;
                if (GetTokenInformation(tok, TokenUser, tb, sizeof(tb), &cb)) {
                    PSID s = reinterpret_cast<TOKEN_USER*>(tb)->User.Sid;
                    sid.assign((uint8_t*)s, (uint8_t*)s + GetLengthSid(s));
                }
                if (GetTokenInformation(tok, TokenIntegrityLevel, tb, sizeof(tb), &cb)) {
                    PSID s = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(tb)->Label.Sid;
                    il = *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1);
                }
                TOKEN_ELEVATION te{};
                if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &cb)) elevated = te.TokenIsElevated;
                CloseHandle(tok);
            }
            CloseHandle(hp);
        }
        DWORD s = 0;
        if (ProcessIdToSessionId(pid, &s)) session = s;

        RecordBuilder b(out);
        auto* r = b.Begin<TGC_SNAP_PROCESS>(TGC_EV_SNAP_PROCESS, pid);
        r->ParentProcessId = pe.th32ParentProcessID;
        r->ThreadCount = pe.cntThreads;
        r->CreateTime = createTime;
        r->SessionId = session;
        r->IntegrityRid = il;
        r->IsElevated = elevated;
        r->IsWow64 = wow;
        b.VarW(TGC_OFS(TGC_SNAP_PROCESS, ImagePath), image.empty() ? std::wstring(pe.szExeFile) : image);
        b.VarW(TGC_OFS(TGC_SNAP_PROCESS, CommandLine), cmdline);
        b.Var(TGC_OFS(TGC_SNAP_PROCESS, UserSid), sid.data(), sid.size());
        b.End();

        if (pid > 4) {
            HANDLE ms = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (ms != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me{ sizeof(me) };
                for (BOOL m = Module32FirstW(ms, &me); m; m = Module32NextW(ms, &me)) {
                    auto* mr = b.Begin<TGC_SNAP_MODULE>(TGC_EV_SNAP_MODULE, pid);
                    mr->Base = (uint64_t)(ULONG_PTR)me.modBaseAddr;
                    mr->Size = me.modBaseSize;
                    b.VarW(TGC_OFS(TGC_SNAP_MODULE, Path), me.szExePath);
                    b.End();
                }
                CloseHandle(ms);
            }
        }
        sink_.Append(out);
        if (initial && enrich_ && !image.empty()) enrich_->OnExistingProcess(pid, createTime, image);
        if (opt_.memory && pid > 4) Memory(pid);
    }
    CloseHandle(snap);
}

void Snapshotter::Memory(uint32_t pid) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) return;
    std::vector<uint8_t> out;
    std::vector<uint8_t> head(opt_.execRegionCaptureBytes);
    MEMORY_BASIC_INFORMATION mbi;
    const DWORD execMask = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    uint8_t* addr = nullptr;
    for (int guard = 0; guard < 1000000 && VirtualQueryEx(hp, addr, &mbi, sizeof(mbi)) == sizeof(mbi); guard++) {
        uint8_t* next = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        bool exec = (mbi.State == MEM_COMMIT) && (mbi.Protect & execMask);
        if (exec || (opt_.allMemoryRegions && mbi.State != MEM_FREE)) {
            RecordBuilder b(out);
            auto* r = b.Begin<TGC_SNAP_MEMREGION>(TGC_EV_SNAP_MEMREGION, pid);
            r->BaseAddress = (uint64_t)(ULONG_PTR)mbi.BaseAddress;
            r->AllocationBase = (uint64_t)(ULONG_PTR)mbi.AllocationBase;
            r->RegionSize = mbi.RegionSize;
            r->Protect = mbi.Protect;
            r->AllocationProtect = mbi.AllocationProtect;
            r->Type = mbi.Type;
            r->State = mbi.State;
            if (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) {
                wchar_t name[1024];
                DWORD n = K32GetMappedFileNameW(hp, mbi.BaseAddress, name, 1024);
                if (n) b.VarW(TGC_OFS(TGC_SNAP_MEMREGION, MappedFile), std::wstring_view(name, n));
            }
            // Unbacked executable memory: capture the head (shellcode / reflective PE header).
            if (exec && mbi.Type != MEM_IMAGE && !head.empty()) {
                SIZE_T got = 0;
                SIZE_T want = std::min<SIZE_T>(head.size(), mbi.RegionSize);
                if (ReadProcessMemory(hp, mbi.BaseAddress, head.data(), want, &got) && got) {
                    b.Var(TGC_OFS(TGC_SNAP_MEMREGION, Data), head.data(), got);
                }
            }
            b.End();
        }
        if (next <= addr) break;
        addr = next;
    }
    CloseHandle(hp);
    sink_.Append(out);
}

size_t CollectKeyObjectNames(std::unordered_map<uint64_t, std::wstring>& out, uint32_t budgetMs) {
    const ULONGLONG deadline = GetTickCount64() + budgetMs;
    std::vector<uint8_t> buf(16u << 20);
    ULONG ret = 0;
    NTSTATUS st;
    while ((st = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)kSystemExtendedHandleInformation, buf.data(),
                                          (ULONG)buf.size(), &ret)) == kStatusInfoLengthMismatch) {
        if (buf.size() >= (512u << 20)) return 0;
        buf.resize(std::max<size_t>(buf.size() * 2, ret + (1u << 20)));
    }
    if (st < 0) return 0;
    auto* info = reinterpret_cast<HANDLE_INFO_EX*>(buf.data());
    size_t maxEntries = (buf.size() - offsetof(HANDLE_INFO_EX, Handles)) / sizeof(HANDLE_ENTRY_EX);
    size_t count = std::min<size_t>(info->NumberOfHandles, maxEntries);

    std::unordered_map<ULONG_PTR, HANDLE> procs;
    std::unordered_map<USHORT, bool> isKeyType;          // learned once per type index
    HANDLE self = GetCurrentProcess();
    size_t added = 0;
    for (size_t i = 0; i < count; i++) {
        if ((i & 0x3FF) == 0 && GetTickCount64() > deadline) break;
        const auto& h = info->Handles[i];
        const uint64_t obj = (uint64_t)(ULONG_PTR)h.Object;
        auto kt = isKeyType.find(h.ObjectTypeIndex);
        if (kt != isKeyType.end() && !kt->second) continue;       // not a registry key: no duplication needed
        if (obj && out.count(obj)) continue;

        HANDLE src;
        auto it = procs.find(h.UniqueProcessId);
        if (it == procs.end()) src = procs[h.UniqueProcessId] = OpenProcess(PROCESS_DUP_HANDLE, FALSE, (DWORD)h.UniqueProcessId);
        else src = it->second;
        HANDLE dup = nullptr;
        if (!src || !DuplicateHandle(src, (HANDLE)h.HandleValue, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) continue;
        if (kt == isKeyType.end()) {
            bool key = QueryObjectString(dup, kObjectTypeInformation) == L"Key";
            isKeyType[h.ObjectTypeIndex] = key;
            if (!key) { CloseHandle(dup); continue; }
        }
        std::wstring name = QueryObjectString(dup, kObjectNameInformation);   // key name queries never block
        CloseHandle(dup);
        if (obj && !name.empty()) { out.emplace(obj, std::move(name)); added++; }
    }
    for (auto& [pid, hp] : procs) if (hp) CloseHandle(hp);
    return added;
}

void Snapshotter::Handles() {
    std::vector<uint8_t> buf(16u << 20);
    ULONG ret = 0;
    NTSTATUS st;
    while ((st = NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)kSystemExtendedHandleInformation, buf.data(),
                                          (ULONG)buf.size(), &ret)) == kStatusInfoLengthMismatch) {
        if (buf.size() >= (512u << 20)) return;
        buf.resize(std::max<size_t>(buf.size() * 2, ret + (1u << 20)));
    }
    if (st < 0) return;
    auto* info = reinterpret_cast<HANDLE_INFO_EX*>(buf.data());
    size_t maxEntries = (buf.size() - offsetof(HANDLE_INFO_EX, Handles)) / sizeof(HANDLE_ENTRY_EX);
    size_t count = std::min<size_t>(info->NumberOfHandles, maxEntries);

    std::unordered_map<ULONG_PTR, HANDLE> procs;          // pid -> handle with DUP rights
    std::unordered_map<USHORT, std::wstring> typeNames;
    FileNameResolver resolver;
    std::vector<uint8_t> out;
    HANDLE self = GetCurrentProcess();
    DWORD selfPid = GetCurrentProcessId();

    for (size_t i = 0; i < count; i++) {
        if ((i & 0xFFF) == 0 && WaitForSingleObject(stop_, 0) == WAIT_OBJECT_0) break;
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == selfPid) continue;

        HANDLE src = nullptr;
        auto it = procs.find(h.UniqueProcessId);
        if (it == procs.end()) {
            src = OpenProcess(PROCESS_DUP_HANDLE, FALSE, (DWORD)h.UniqueProcessId);
            procs[h.UniqueProcessId] = src;
        } else {
            src = it->second;
        }

        HANDLE dup = nullptr;
        if (src) DuplicateHandle(src, (HANDLE)h.HandleValue, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);

        std::wstring& type = typeNames[h.ObjectTypeIndex];
        if (type.empty() && dup) type = QueryObjectString(dup, kObjectTypeInformation);

        std::wstring name;
        DWORD fileType = 0;
        if (dup) {
            if (type == L"File") {
                resolver.Resolve(dup, name, fileType);   // takes ownership
                dup = nullptr;
            } else if (type == L"Process") {
                name = L"pid:" + std::to_wstring(GetProcessId(dup));
            } else if (type == L"Thread") {
                name = L"tid:" + std::to_wstring(GetThreadId(dup)) + L" pid:" + std::to_wstring(GetProcessIdOfThread(dup));
            } else {
                name = QueryObjectString(dup, kObjectNameInformation);
            }
            if (dup) CloseHandle(dup);
        }

        RecordBuilder b(out);
        auto* r = b.Begin<TGC_SNAP_HANDLE>(TGC_EV_SNAP_HANDLE, (uint32_t)h.UniqueProcessId);
        r->HandleValue = h.HandleValue;
        r->ObjectAddress = (uint64_t)(ULONG_PTR)h.Object;
        r->GrantedAccess = h.GrantedAccess;
        r->ObjectTypeIndex = h.ObjectTypeIndex;
        r->HandleAttributes = h.HandleAttributes;
        r->FileType = fileType;
        b.VarW(TGC_OFS(TGC_SNAP_HANDLE, TypeName), type);
        b.VarW(TGC_OFS(TGC_SNAP_HANDLE, ObjectName), name);
        b.End();
        if (out.size() > (512u << 10)) { sink_.Append(out); out.clear(); }
    }
    sink_.Append(out);
    for (auto& [pid, hp] : procs) if (hp) CloseHandle(hp);
}

void Snapshotter::Sockets() {
    std::vector<uint8_t> out;
    std::vector<uint8_t> buf;
    auto fetch = [&](auto fn, ULONG af, auto cls) -> bool {
        DWORD size = 0;
        fn(nullptr, &size, FALSE, af, cls, 0);
        for (int tries = 0; tries < 4; tries++) {
            buf.resize(size + 4096);
            size = (DWORD)buf.size();
            if (fn(buf.data(), &size, FALSE, af, cls, 0) == NO_ERROR) return true;
        }
        return false;
    };
    RecordBuilder b(out);

    if (fetch(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL)) {
        auto* t = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const auto& row = t->table[i];
            auto* r = b.Begin<TGC_SNAP_SOCKET>(TGC_EV_SNAP_SOCKET, row.dwOwningPid);
            r->State = row.dwState;
            FillTuple4(r->Tuple, row.dwLocalAddr, row.dwLocalPort, row.dwRemoteAddr, row.dwRemotePort, 6);
            b.End();
        }
    }
    if (fetch(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL)) {
        auto* t = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const auto& row = t->table[i];
            auto* r = b.Begin<TGC_SNAP_SOCKET>(TGC_EV_SNAP_SOCKET, row.dwOwningPid);
            r->State = row.dwState;
            r->Tuple.AddressFamily = 23;
            r->Tuple.Protocol = 6;
            memcpy(r->Tuple.LocalAddress, row.ucLocalAddr, 16);
            memcpy(r->Tuple.RemoteAddress, row.ucRemoteAddr, 16);
            r->Tuple.LocalPort = _byteswap_ushort((USHORT)row.dwLocalPort);
            r->Tuple.RemotePort = _byteswap_ushort((USHORT)row.dwRemotePort);
            b.End();
        }
    }
    if (fetch(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID)) {
        auto* t = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const auto& row = t->table[i];
            auto* r = b.Begin<TGC_SNAP_SOCKET>(TGC_EV_SNAP_SOCKET, row.dwOwningPid);
            FillTuple4(r->Tuple, row.dwLocalAddr, row.dwLocalPort, 0, 0, 17);
            b.End();
        }
    }
    if (fetch(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID)) {
        auto* t = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const auto& row = t->table[i];
            auto* r = b.Begin<TGC_SNAP_SOCKET>(TGC_EV_SNAP_SOCKET, row.dwOwningPid);
            r->Tuple.AddressFamily = 23;
            r->Tuple.Protocol = 17;
            memcpy(r->Tuple.LocalAddress, row.ucLocalAddr, 16);
            r->Tuple.LocalPort = _byteswap_ushort((USHORT)row.dwLocalPort);
            b.End();
        }
    }
    sink_.Append(out);
}

} // namespace tgc
