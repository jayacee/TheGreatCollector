// driver_link.cpp
#include "driver_link.h"
#include <fltUser.h>

#pragma comment(lib, "fltlib.lib")

namespace tgc {

bool DriverLink::EnsureConnected() {
    std::lock_guard lk(portMu_);
    if (port_ != INVALID_HANDLE_VALUE) return true;

    TGC_CONNECT_CONTEXT ctx{ TGC_CONNECT_MAGIC, TGC_PROTOCOL_VERSION };
    HANDLE h = INVALID_HANDLE_VALUE;
    HRESULT hr = FilterConnectCommunicationPort(TGC_PORT_NAME, 0, &ctx, sizeof(ctx), nullptr, &h);
    if (FAILED(hr)) {
        static HRESULT lastHr = S_OK;
        if (hr != lastHr) { Log(L"driver port connect failed 0x%08X (driver loaded? running as SYSTEM?)", hr); lastHr = hr; }
        return false;
    }
    port_ = h;
    totals_.connected = true;
    Log(L"connected to kernel sensor");

    // Push capture configuration immediately.
    TGC_COMMAND cmd{};
    cmd.Command = TGC_CMD_SET_CONFIG;
    cmd.u.Config = cfg_;
    DWORD ret = 0;
    hr = FilterSendMessage(port_, &cmd, sizeof(cmd), nullptr, 0, &ret);
    if (FAILED(hr)) Log(L"SET_CONFIG failed 0x%08X", hr);
    return true;
}

bool DriverLink::SendCommand(const TGC_COMMAND& cmd) {
    HANDLE h;
    { std::lock_guard lk(portMu_); h = port_; }
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD ret = 0;
    return SUCCEEDED(FilterSendMessage(h, (LPVOID)&cmd, sizeof(cmd), nullptr, 0, &ret));
}

bool DriverLink::SetConfig(const TGC_CONFIG& cfg) {
    cfg_ = cfg;
    TGC_COMMAND cmd{};
    cmd.Command = TGC_CMD_SET_CONFIG;
    cmd.u.Config = cfg;
    return SendCommand(cmd);
}

bool DriverLink::SetProcessPolicy(uint32_t pid, int64_t createTime, uint32_t tier) {
    TGC_COMMAND cmd{};
    cmd.Command = TGC_CMD_SET_PROCESS_POLICY;
    cmd.u.Policy.ProcessId = pid;
    cmd.u.Policy.CreateTime = createTime;
    cmd.u.Policy.Tier = tier;
    return SendCommand(cmd);
}

void DriverLink::ReaderLoop() {
    const DWORD bufSize = 4u << 20;
    std::vector<uint8_t> buf(bufSize);

    while (!stop_) {
        if (!EnsureConnected()) {
            Sleep(2000);
            continue;
        }
        HANDLE h;
        { std::lock_guard lk(portMu_); h = port_; }

        TGC_COMMAND cmd{};
        cmd.Command = TGC_CMD_GET_EVENTS;
        cmd.u.GetEvents.TimeoutMs = 250;
        DWORD ret = 0;
        HRESULT hr = FilterSendMessage(h, &cmd, sizeof(cmd), buf.data(), bufSize, &ret);
        if (FAILED(hr)) {
            Log(L"GET_EVENTS failed 0x%08X, reconnecting", hr);
            std::lock_guard lk(portMu_);
            if (port_ == h) { CloseHandle(port_); port_ = INVALID_HANDLE_VALUE; totals_.connected = false; }
            Sleep(500);
            continue;
        }
        if (ret < sizeof(TGC_EVENTS_REPLY)) continue;

        auto* reply = reinterpret_cast<const TGC_EVENTS_REPLY*>(buf.data());
        totals_.queued = reply->EventsQueuedTotal;
        totals_.dropped = reply->EventsDroppedTotal;
        totals_.bytesDropped = reply->BytesDroppedTotal;
        totals_.queueBytes = reply->QueueBytesNow;

        uint32_t avail = std::min<uint32_t>(reply->BytesReturned, ret - (DWORD)sizeof(TGC_EVENTS_REPLY));
        if (avail == 0) continue;
        const uint8_t* p = buf.data() + sizeof(TGC_EVENTS_REPLY);

        // Validate framing before anything downstream trusts it.
        uint32_t off = 0;
        while (off + sizeof(TGC_EVENT_HEADER) <= avail) {
            auto* rec = reinterpret_cast<const TGC_EVENT_HEADER*>(p + off);
            if (rec->Size < sizeof(TGC_EVENT_HEADER) || rec->Size > avail - off || (rec->Size & 7)) {
                Log(L"malformed record at %u (size %u) - discarding rest of batch", off, rec->Size);
                break;
            }
            if (onRecord_) onRecord_(rec);
            off += rec->Size;
        }
        if (off && onBatch_) onBatch_(std::make_shared<std::vector<uint8_t>>(p, p + off));
    }
}

void DriverLink::Start(int readerThreads) {
    stop_ = false;
    for (int i = 0; i < readerThreads; i++) readers_.emplace_back([this] { ReaderLoop(); });
}

void DriverLink::Stop() {
    stop_ = true;
    for (auto& t : readers_) if (t.joinable()) t.join();     // GET_EVENTS waits at most 250 ms
    readers_.clear();
    std::lock_guard lk(portMu_);
    if (port_ != INVALID_HANDLE_VALUE) { CloseHandle(port_); port_ = INVALID_HANDLE_VALUE; }
    totals_.connected = false;
}

} // namespace tgc
