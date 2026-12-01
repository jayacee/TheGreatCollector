// pipe_server.cpp - \\.\pipe\TheGreatCollector
//
// Layered defences, outermost first:
//   1. PIPE_REJECT_REMOTE_CLIENTS + DACL denying NETWORK logons.
//   2. DACL: SYSTEM, Administrators, optional "TheGreatCollector Readers" group.
//   3. FILE_FLAG_FIRST_PIPE_INSTANCE: if someone squatted the name, startup fails loudly.
//   4. Token check via impersonation (SYSTEM / Administrators / readers group).
//   5. Authenticated ECDH handshake (server identity pinned by clients) + AES-256-GCM.
//   6. Bounded per-client queue: a slow or stalled consumer can't exhaust service memory.
#include "pipe_server.h"
#include <sddl.h>
#include <shlobj.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace tgc {

static bool WriteFileAll(const std::wstring& path, const std::vector<uint8_t>& data) {
    size_t slash = path.find_last_of(L'\\');
    if (slash != std::wstring::npos) SHCreateDirectoryExW(nullptr, path.substr(0, slash).c_str(), nullptr);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    BOOL ok = WriteFile(h, data.data(), (DWORD)data.size(), &n, nullptr);
    CloseHandle(h);
    return ok && n == data.size();
}

static std::wstring GroupSidString(const std::wstring& group) {
    if (group.empty()) return {};
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD cbSid = sizeof(sid);
    wchar_t domain[256];
    DWORD cchDomain = 256;
    SID_NAME_USE use;
    if (!LookupAccountNameW(nullptr, group.c_str(), sid, &cbSid, domain, &cchDomain, &use)) return {};
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(sid, &s)) return {};
    std::wstring r = s;
    LocalFree(s);
    return r;
}

bool PipeServer::Start(std::wstring& err) {
    std::vector<uint8_t> pub;
    identity_ = LoadOrCreateIdentityKey(pub, err);
    if (!identity_) return false;
    if (!opt_.publicKeyPath.empty() && !WriteFileAll(opt_.publicKeyPath, pub)) {
        Log(L"warning: could not write %s", opt_.publicKeyPath.c_str());
    }

    std::wstring sddl = L"D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";
    std::wstring readers = GroupSidString(opt_.readersGroup);
    if (!readers.empty()) sddl += L"(A;;GRGW;;;" + readers + L")";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd_, nullptr)) {
        err = L"pipe security descriptor";
        return false;
    }

    // Create the first instance synchronously so squatting is detected at startup.
    HANDLE first = CreateInstance(true);
    if (first == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        err = (e == ERROR_ACCESS_DENIED || e == ERROR_PIPE_BUSY)
            ? L"pipe name already exists - possible pipe squatting, refusing to start"
            : L"CreateNamedPipe failed";
        return false;
    }
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    acceptor_ = std::thread([this, first] {
        HANDLE pending = first;
        for (;;) {
            HANDLE p = pending != INVALID_HANDLE_VALUE ? pending : CreateInstance(false);
            pending = INVALID_HANDLE_VALUE;
            if (p == INVALID_HANDLE_VALUE) {
                if (WaitForSingleObject(stopEvent_, 1000) == WAIT_OBJECT_0) return;
                continue;
            }
            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            BOOL ok = ConnectNamedPipe(p, &ov);
            DWORD e = GetLastError();
            if (!ok && e == ERROR_IO_PENDING) {
                HANDLE hs[2] = { ov.hEvent, stopEvent_ };
                if (WaitForMultipleObjects(2, hs, FALSE, INFINITE) != WAIT_OBJECT_0) {
                    CancelIoEx(p, &ov);
                    DWORD n; GetOverlappedResult(p, &ov, &n, TRUE);
                    CloseHandle(ov.hEvent);
                    CloseHandle(p);
                    return;
                }
                DWORD n = 0;
                ok = GetOverlappedResult(p, &ov, &n, FALSE);
            } else if (!ok && e == ERROR_PIPE_CONNECTED) {
                ok = TRUE;
            }
            CloseHandle(ov.hEvent);
            if (!ok) { CloseHandle(p); continue; }

            auto c = std::make_shared<Client>();
            c->pipe = p;
            {
                std::lock_guard lk(clientsMu_);
                clients_.push_back(c);
            }
            c->worker = std::thread([this, c] { ClientLoop(c); });
            Reap();
        }
    });
    Log(L"pipe server listening on %s", opt_.pipeName.c_str());
    return true;
}

HANDLE PipeServer::CreateInstance(bool first) {
    SECURITY_ATTRIBUTES sa{ sizeof(sa), sd_, FALSE };
    DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
    return CreateNamedPipeW(opt_.pipeName.c_str(), openMode,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES, 1u << 20, 64u << 10, 0, &sa);
}

bool PipeServer::AuthorizeClient(HANDLE pipe, uint32_t& pid, std::wstring& why) {
    ULONG clientPid = 0;
    GetNamedPipeClientProcessId(pipe, &clientPid);
    pid = clientPid;

    if (!ImpersonateNamedPipeClient(pipe)) { why = L"impersonation failed"; return false; }
    HANDLE tok = nullptr;
    BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tok);
    RevertToSelf();
    if (!opened) { why = L"no client token"; return false; }

    BOOL allowed = FALSE;
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD cb = sizeof(sidBuf);
    if (CreateWellKnownSid(WinLocalSystemSid, nullptr, sidBuf, &cb)) CheckTokenMembership(tok, sidBuf, &allowed);
    cb = sizeof(sidBuf);
    if (!allowed && CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sidBuf, &cb)) CheckTokenMembership(tok, sidBuf, &allowed);
    if (!allowed && !opt_.readersGroup.empty()) {
        DWORD cbSid = sizeof(sidBuf);
        wchar_t domain[256];
        DWORD cchDomain = 256;
        SID_NAME_USE use;
        if (LookupAccountNameW(nullptr, opt_.readersGroup.c_str(), sidBuf, &cbSid, domain, &cchDomain, &use)) {
            CheckTokenMembership(tok, sidBuf, &allowed);
        }
    }
    CloseHandle(tok);

    // Audit trail: which binary is reading telemetry.
    wchar_t image[MAX_PATH] = L"?";
    if (HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, clientPid)) {
        DWORD n = MAX_PATH;
        QueryFullProcessImageNameW(hp, 0, image, &n);
        CloseHandle(hp);
    }
    Log(L"pipe client pid %lu (%s): %s", clientPid, image, allowed ? L"authorized" : L"DENIED");
    // Extension point: require a specific Authenticode signer for `image` (WinVerifyTrust).
    if (!allowed) why = L"client not SYSTEM/Administrators/readers group";
    return allowed != FALSE;
}

void PipeServer::ClientLoop(std::shared_ptr<Client> c) {
    SecureChannel ch;
    uint32_t mask = 0;
    std::wstring why;
    bool handshakeDone = false;

    // A client that connects and never completes the handshake must not pin a thread.
    std::thread watchdog([c, &handshakeDone] {
        std::unique_lock lk(c->mu);
        if (!c->cv.wait_for(lk, std::chrono::seconds(5), [&] { return handshakeDone || c->dead; })) {
            CancelIoEx(c->pipe, nullptr);
        }
    });
    bool ok = ch.ServerHandshake(c->pipe, identity_, mask, why,
                                 [&](std::wstring& e) { return AuthorizeClient(c->pipe, c->pid, e); });
    { std::lock_guard lk(c->mu); handshakeDone = true; }
    c->cv.notify_all();
    watchdog.join();

    if (!ok) {
        Log(L"pipe client rejected: %s", why.c_str());
    } else {
        if (opt_.onClient) opt_.onClient(c->pid, true);
        bool alive = true;
        if (opt_.spool && opt_.spool->IsOpen()) {
            // Replay the backlog. A large one takes minutes, so batches published meanwhile go
            // to the spool behind it (Publish sees `draining`) rather than piling up in this
            // client's memory queue, where they were lost if the client left before the replay
            // ended. The switch to live happens only when the spool is empty, decided under
            // clientsMu_, which Publish holds while spooling: no batch can fall between the two.
            { std::lock_guard lk(clientsMu_); std::lock_guard clk(c->mu); c->draining = true; }
            size_t replayed = 0;
            for (;;) {
                bool gone = false;
                replayed += opt_.spool->Drain([&](const uint8_t* p, size_t n) {
                    if (ch.Send(c->pipe, TGC_FRAME_EVENTS, p, (uint32_t)n)) return true;
                    gone = true;
                    return false;
                });
                if (gone) { alive = false; break; }
                std::lock_guard lk(clientsMu_);
                std::lock_guard clk(c->mu);
                if (c->dead) { alive = false; break; }
                if (opt_.spool->Empty()) { c->draining = false; c->ready = true; break; }
            }
            if (alive) Log(L"spool: backlog replayed (%zu batches); pipe client pid %lu is now live", replayed, c->pid);
        } else {
            std::lock_guard lk(c->mu);
            c->ready = true;
        }
        while (alive) {
            Batch b;
            {
                std::unique_lock lk(c->mu);
                c->cv.wait(lk, [&] { return c->dead || !c->q.empty(); });
                if (c->dead) break;
                b = std::move(c->q.front());
                c->q.pop_front();
            }
            if (b->size() > TGC_MAX_FRAME) continue;
            if (!ch.Send(c->pipe, TGC_FRAME_EVENTS, b->data(), (uint32_t)b->size())) {
                std::lock_guard lk(c->mu);
                c->q.push_front(std::move(b));   // not delivered: keep it for the spool below
                break;
            }
        }
        Log(L"pipe client pid %lu disconnected", c->pid);
        if (opt_.onClient) opt_.onClient(c->pid, false);
    }
    FlushFileBuffers(c->pipe);
    DisconnectNamedPipe(c->pipe);

    // Batches still queued for this client: if it was the only consumer, nobody else has them,
    // so they go back to the spool (in order: Publish is held off by clientsMu_, and while this
    // client was live nothing newer was spooled). With another consumer attached they were
    // delivered (or spooled) for that one already.
    std::lock_guard lk(clientsMu_);
    std::deque<Batch> left;
    {
        std::lock_guard clk(c->mu);
        c->dead = true;
        c->ready = c->draining = false;
        left.swap(c->q);
    }
    if (!left.empty() && opt_.spool && opt_.spool->IsOpen()) {
        bool other = false;
        for (auto& o : clients_) {
            if (o == c) continue;
            std::lock_guard olk(o->mu);
            if (!o->dead && (o->ready || o->draining)) { other = true; break; }
        }
        if (!other) {
            size_t n = 0;
            for (auto& b : left) n += opt_.spool->Append(*b) ? 1 : 0;
            Log(L"spool: %zu undelivered batches of pipe client pid %lu kept for the next consumer", n, c->pid);
        }
    }
}

void PipeServer::Publish(Batch b) {
    std::lock_guard lk(clientsMu_);
    bool delivered = false, draining = false;
    for (auto& c : clients_) {
        std::lock_guard clk(c->mu);
        if (c->dead) continue;
        if (c->draining) { draining = true; continue; }   // gets it from the spool, after its backlog
        if (!c->ready) continue;
        delivered = true;
        if (c->q.size() >= opt_.maxQueuedBatchesPerClient) {
            c->q.pop_front();          // drop oldest; the SIEM sees the Sequence gap
            dropped_++;
        }
        c->q.push_back(b);
        c->cv.notify_one();
    }
    // Nobody is listening, or a consumer is still replaying its backlog: keep it (encrypted).
    if ((!delivered || draining) && opt_.spool) opt_.spool->Append(*b);
}

void PipeServer::Reap() {
    std::list<std::shared_ptr<Client>> dead;
    {
        std::lock_guard lk(clientsMu_);
        for (auto it = clients_.begin(); it != clients_.end();) {
            bool isDead;
            { std::lock_guard clk((*it)->mu); isDead = (*it)->dead; }
            if (isDead) { dead.push_back(*it); it = clients_.erase(it); }
            else ++it;
        }
    }
    for (auto& c : dead) {
        if (c->worker.joinable()) c->worker.join();
        CloseHandle(c->pipe);
    }
}

uint32_t PipeServer::ClientCount() {
    std::lock_guard lk(clientsMu_);
    uint32_t n = 0;
    for (auto& c : clients_) { std::lock_guard clk(c->mu); if ((c->ready || c->draining) && !c->dead) n++; }
    return n;
}

void PipeServer::Stop() {
    if (stopEvent_) SetEvent(stopEvent_);
    if (acceptor_.joinable()) acceptor_.join();
    std::list<std::shared_ptr<Client>> all;
    {
        std::lock_guard lk(clientsMu_);
        all.swap(clients_);
    }
    for (auto& c : all) {
        { std::lock_guard clk(c->mu); c->dead = true; }
        c->cv.notify_all();
        CancelIoEx(c->pipe, nullptr);
        if (c->worker.joinable()) c->worker.join();
        CloseHandle(c->pipe);
    }
    if (stopEvent_) { CloseHandle(stopEvent_); stopEvent_ = nullptr; }
    if (sd_) { LocalFree(sd_); sd_ = nullptr; }
    if (identity_) { NCryptFreeObject(identity_); identity_ = 0; }
}

} // namespace tgc
