// packet_capture.cpp - see packet_capture.h.
#include "packet_capture.h"
#include <evntrace.h>
#include <evntcons.h>
#include <algorithm>

#pragma comment(lib, "advapi32.lib")

namespace tgc {
namespace {

constexpr wchar_t kSessionName[] = L"TheGreatCollector-Packets";
// Microsoft-Windows-NDIS-PacketCapture; event 1001 = PacketFragment
// {MiniportIfIndex:u32, LowerIfIndex:u32, FragmentSize:u32, Fragment[FragmentSize], ...}
constexpr GUID kNdisCaptureGuid = { 0x2ed6006e, 0x4729, 0x4609, { 0xb4, 0x23, 0x3e, 0xe7, 0xbc, 0xd6, 0x78, 0xef } };
// All keywords. The capture filter only captures media whose keyword is enabled (Ethernet802.3,
// Native802.11, WirelessWAN, Tunnel, VMSwitch, ...): enabling just the bits event 1001 is logged
// under leaves capture off. This matches what a NetEventPacketCapture session enables (verified
// live: frames flowed only while such a session or `netsh trace capture=yes` was running).
constexpr ULONGLONG kKeywords = ~0ull;
constexpr ULONGLONG kAttributionDelayMs = 1500;

inline uint16_t Be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

uint64_t Fnv(const void* p, size_t n, uint64_t h = 1469598103934665603ull) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211ull;
    return h;
}

TGC_NET_TUPLE Swapped(const TGC_NET_TUPLE& t) {
    TGC_NET_TUPLE s = t;
    memcpy(s.LocalAddress, t.RemoteAddress, 16);
    memcpy(s.RemoteAddress, t.LocalAddress, 16);
    s.LocalPort = t.RemotePort;
    s.RemotePort = t.LocalPort;
    return s;
}

} // namespace

bool PacketCapture::Start(std::wstring& err) {
    if (!opt_.enabled) { err = L"disabled"; return false; }
    props_.assign(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName), 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_.data());
    auto reset = [&] {
        memset(props_.data(), 0, props_.size());
        p->Wnode.BufferSize = (ULONG)props_.size();
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 2;                       // system time (FILETIME), same as everything else
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->BufferSize = 1024;                             // KB: frames are large
        p->MinimumBuffers = 32;
        p->MaximumBuffers = 512;
        p->FlushTimer = 1;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    };
    reset();
    ControlTraceW(0, kSessionName, p, EVENT_TRACE_CONTROL_STOP);     // left over by a crashed instance
    reset();
    TRACEHANDLE session = 0;
    ULONG st = StartTraceW(&session, kSessionName, p);
    if (st != ERROR_SUCCESS) { err = L"StartTrace " + std::to_wstring(st); return false; }
    session_ = session;
    ENABLE_TRACE_PARAMETERS etp{};
    etp.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    etp.EnableProperty = EVENT_ENABLE_PROPERTY_ENABLE_KEYWORD_0;   // as the NetEvent session sets it
    st = EnableTraceEx2(session_, &kNdisCaptureGuid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                        kKeywords, 0, 0, &etp);
    if (st != ERROR_SUCCESS) { err = L"EnableTraceEx2(NDIS-PacketCapture) " + std::to_wstring(st); Stop(); return false; }

    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(kSessionName);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = &PacketCapture::EventThunk;
    lf.Context = this;
    TRACEHANDLE trace = OpenTraceW(&lf);
    if (trace == INVALID_PROCESSTRACE_HANDLE) { err = L"OpenTrace " + std::to_wstring(GetLastError()); Stop(); return false; }
    trace_ = trace;
    stop_ = false;
    running_ = true;
    consumer_ = std::thread([trace] { TRACEHANDLE t = trace; ProcessTrace(&t, 1, nullptr, nullptr); });
    processor_ = std::thread([this] { Processor(); });
    Log(L"packet capture: NDIS-PacketCapture session started (snap %u B/packet, %u B/flow direction)",
        opt_.snapBytes, opt_.perFlowDirectionBytes);
    return true;
}

void PacketCapture::Stop() {
    if (session_) {
        std::vector<uint8_t> buf(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName), 0);
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
        p->Wnode.BufferSize = (ULONG)buf.size();
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(session_, nullptr, p, EVENT_TRACE_CONTROL_STOP);   // also stops the capture filter
        session_ = 0;
    }
    if (trace_ != INVALID_PROCESSTRACE_HANDLE) { CloseTrace(trace_); trace_ = INVALID_PROCESSTRACE_HANDLE; }
    if (consumer_.joinable()) consumer_.join();
    stop_ = true;
    if (processor_.joinable()) processor_.join();
    running_ = false;
}

void PacketCapture::FillStats(TGC_SENSOR_STATS* s) {
    // No stats field for unparsed frames (mostly Wi-Fi management frames such as beacons, which
    // carry no IP): report the trend in the log the first time, then at most every 10 minutes.
    static uint64_t lastUnparsed = 0;
    static ULONGLONG lastLog = 0;
    if (unparsed_ != lastUnparsed && (lastLog == 0 || GetTickCount64() - lastLog > 600000)) {
        lastUnparsed = unparsed_;
        lastLog = GetTickCount64();
        Log(L"packet capture: %llu frames seen, %llu without IP payload (802.11 management, ARP, ...)", (uint64_t)frames_, lastUnparsed);
    }
    s->PacketFrames = frames_;
    s->PacketPayloadBytes = payloadBytes_;
    s->PacketUnattributed = unattributed_;
    s->PacketCaptureRunning = running_ ? 1 : 0;
    if (!running_) return;
    std::vector<uint8_t> buf(sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName) * 2, 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
    p->Wnode.BufferSize = (ULONG)buf.size();
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    if (ControlTraceW(0, kSessionName, p, EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS)
        s->PacketEventsLost = (uint64_t)p->EventsLost + p->RealTimeBuffersLost + p->LogBuffersLost;
    else
        s->PacketCaptureRunning = 0;
}

void WINAPI PacketCapture::EventThunk(PEVENT_RECORD rec) {
    static_cast<PacketCapture*>(rec->UserContext)->OnEvent(rec);
}

void PacketCapture::OnEvent(const EVENT_RECORD* rec) {
    if (!IsEqualGUID(rec->EventHeader.ProviderId, kNdisCaptureGuid) || rec->EventHeader.EventDescriptor.Id != 1001) return;
    const uint8_t* d = static_cast<const uint8_t*>(rec->UserData);
    if (rec->UserDataLength < 12) return;
    uint32_t fragSize;
    memcpy(&fragSize, d + 8, 4);
    size_t n = std::min<size_t>(fragSize, rec->UserDataLength - 12);
    const uint8_t* f = d + 12;
    frames_++;

    // The same frame can be logged at more than one capture point: drop exact repeats.
    uint64_t hash = Fnv(f, std::min<size_t>(n, 128), Fnv(&fragSize, 4));
    if (!recent_.insert(hash).second) return;
    recentOrder_.push_back(hash);
    if (recentOrder_.size() > 4096) { recent_.erase(recentOrder_.front()); recentOrder_.pop_front(); }

    Pkt p;
    if (!ParseFrame(f, n, opt_.snapBytes, p)) {
        // The first few frames we cannot parse are logged (headers only) so an unexpected link
        // type can be identified from the log; every one is counted.
        if (unparsed_++ < 5) {
            uint32_t ifIndex;
            memcpy(&ifIndex, d, 4);
            wchar_t hex[3 * 40 + 1] = {};
            for (size_t i = 0; i < std::min<size_t>(n, 40); i++) swprintf_s(hex + i * 3, 4, L"%02x ", f[i]);
            Log(L"packet capture: unparsed frame on interface %u, %zu bytes: %s", ifIndex, n, hex);
        }
        return;
    }
    if (!p.payloadLen) return;                                  // pure ACKs etc.: TcpIp events already count them
    p.arrival = GetTickCount64();
    p.ts = rec->EventHeader.TimeStamp.QuadPart;
    std::lock_guard lk(mu_);
    if (pending_.size() < 200000) pending_.push_back(std::move(p));
}

// Native 802.11 data frame (what NDIS shows for a Native Wi-Fi miniport): MAC header, then an
// LLC/SNAP header carrying the EtherType. Returns the offset of the IP header, or 0.
static size_t Dot11IpOffset(const uint8_t* f, size_t n, uint16_t& et) {
    if (n < 24 + 8) return 0;
    const uint8_t fc0 = f[0], fc1 = f[1];
    if ((fc0 & 0x03) != 0 || ((fc0 >> 2) & 0x03) != 2) return 0;   // protocol version 0, type Data
    const uint8_t subtype = fc0 >> 4;
    if (subtype & 0x04) return 0;                                   // Null / QoS-Null: no payload
    size_t hdr = 24;
    if ((fc1 & 0x03) == 0x03) hdr += 6;                             // ToDS + FromDS: 4th address
    if (subtype & 0x08) {                                           // QoS data
        hdr += 2;
        if (fc1 & 0x80) hdr += 4;                                   // +HT control
    }
    if (n < hdr + 8) return 0;
    const uint8_t* llc = f + hdr;
    if (llc[0] != 0xAA || llc[1] != 0xAA || llc[2] != 0x03) return 0;   // SNAP
    et = Be16(llc + 6);
    return hdr + 8;
}

bool PacketCapture::ParseFrame(const uint8_t* f, size_t n, uint32_t snapBytes, Pkt& p) {
    if (n < 14) return false;
    size_t off = 14;
    uint16_t et = Be16(f + 12);
    if (et == 0x8100 && n >= 18) { et = Be16(f + 16); off = 18; }   // 802.1Q tag
    if (et != 0x0800 && et != 0x86DD) {
        uint16_t wet = 0;
        if (size_t w = Dot11IpOffset(f, n, wet)) { et = wet; off = w; }   // Wi-Fi adapter
    }
    TGC_NET_TUPLE& t = p.t;
    t = TGC_NET_TUPLE{};
    size_t l4, ipEnd;
    uint8_t proto;
    if (et == 0x0800) {
        if (n < off + 20 || (f[off] >> 4) != 4) return false;
        size_t ihl = (size_t)(f[off] & 0x0F) * 4;
        if ((Be16(f + off + 6) & 0x1FFF) != 0) return false;        // non-first fragment: no L4 header
        proto = f[off + 9];
        t.AddressFamily = 2;
        memcpy(t.LocalAddress, f + off + 12, 4);
        memcpy(t.RemoteAddress, f + off + 16, 4);
        l4 = off + ihl;
        ipEnd = off + Be16(f + off + 2);
    } else if (et == 0x86DD) {
        if (n < off + 40) return false;
        proto = f[off + 6];
        t.AddressFamily = 23;
        memcpy(t.LocalAddress, f + off + 8, 16);
        memcpy(t.RemoteAddress, f + off + 24, 16);
        l4 = off + 40;
        ipEnd = off + 40 + Be16(f + off + 4);
        for (int i = 0; i < 4 && (proto == 0 || proto == 43 || proto == 60); i++) {   // hop-by-hop, routing, dest options
            if (n < l4 + 8) return false;
            proto = f[l4];
            l4 += ((size_t)f[l4 + 1] + 1) * 8;
        }
    } else {
        return false;                                               // ARP, LLDP, ...
    }
    size_t payload;
    if (proto == 6) {
        if (n < l4 + 20) return false;
        payload = l4 + (size_t)(f[l4 + 12] >> 4) * 4;
    } else if (proto == 17) {
        if (n < l4 + 8) return false;
        payload = l4 + 8;
    } else {
        return false;
    }
    t.Protocol = proto;
    t.LocalPort = Be16(f + l4);
    t.RemotePort = Be16(f + l4 + 2);
    if (ipEnd < payload) return false;
    p.payloadLen = (uint32_t)(ipEnd - payload);                    // true length (ignores Ethernet padding)
    size_t present = std::min(ipEnd, n) > payload ? std::min(ipEnd, n) - payload : 0;
    p.payload.assign(f + payload, f + payload + std::min<size_t>(present, snapBytes));
    return true;
}

void PacketCapture::Emit(const Pkt& p, const FlowIndex::Owner& o, bool inbound, const TGC_NET_TUPLE& local, uint64_t offset) {
    std::vector<uint8_t> out;
    RecordBuilder b(out);
    auto* c = b.Begin<TGC_CONTENT>(TGC_EV_CONTENT, o.pid, 0, p.ts);
    c->H.Flags |= TGC_EVF_SRC_PACKET | (p.payload.size() < p.payloadLen ? TGC_EVF_DATA_TRUNCATED : 0);
    c->ObjectKey = o.flowId;
    c->Offset = (int64_t)offset;
    c->OpLength = p.payloadLen;
    c->Method = inbound ? TGC_CM_PACKET_IN : TGC_CM_PACKET_OUT;
    c->Result = TGC_CR_OK;
    c->Tuple = local;
    c->Tuple.Direction = inbound ? 1 : 0;
    b.Var(TGC_OFS(TGC_CONTENT, Data), p.payload.data(), p.payload.size());
    b.End();
    sink_.Append(out);
    payloadBytes_ += p.payload.size();
}

void PacketCapture::Processor() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    ULONGLONG lastSweep = GetTickCount64();
    const ULONGLONG started = GetTickCount64();
    bool warned = false;
    while (!stop_) {
        if (!warned && frames_ == 0 && GetTickCount64() - started > 30000) {
            warned = true;
            Log(L"packet capture: WARNING no frames after 30 s - the NDIS capture filter is not delivering packets "
                L"(PacketFrames in sensor_stats stays 0; network payload is not being captured)");
        }
        Sleep(250);
        std::deque<Pkt> ready;
        {
            std::lock_guard lk(mu_);
            ULONGLONG now = GetTickCount64();
            while (!pending_.empty() && now - pending_.front().arrival >= kAttributionDelayMs) {
                ready.push_back(std::move(pending_.front()));
                pending_.pop_front();
            }
        }
        for (const auto& p : ready) {
            // Which side is this machine? The flow index answers for the local endpoint.
            FlowIndex::Owner o;
            TGC_NET_TUPLE local = p.t;
            bool inbound = false, found = flows_.Find(local, o);
            if (!found) {
                local = Swapped(p.t);
                inbound = found = flows_.Find(local, o);
            }
            if (!found) {
                unattributed_++;
                ULONGLONG sec = GetTickCount64() / 1000;
                if (sec != unattribSecond_) { unattribSecond_ = sec; unattribCount_ = 0; }
                if (++unattribCount_ > opt_.unattributedPerSecond) continue;
                o = FlowIndex::Owner{ 0, 0, true };
                local = p.t;                                      // unknown side: as seen on the wire
            }
            if (!o.content) continue;                              // METADATA tier: no payload
            // Per (flow, direction) byte offset, and the per-flow capture cap.
            TGC_NET_TUPLE k = local;
            k.Direction = inbound ? 1 : 0;
            uint64_t key = o.flowId ? (o.flowId * 2 + (inbound ? 1 : 0)) : Fnv(&k, sizeof(k));
            uint64_t& seen = streamBytes_[key];
            uint64_t offset = seen;
            seen += p.payloadLen;
            if (offset >= opt_.perFlowDirectionBytes) continue;
            Emit(p, o, inbound, local, offset);
        }
        if (streamBytes_.size() > 200000) streamBytes_.clear();
        if (GetTickCount64() - lastSweep > 5000) { flows_.Sweep(); lastSweep = GetTickCount64(); }
    }
}

} // namespace tgc
