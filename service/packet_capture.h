// packet_capture.h - network payload from the in-box NDIS packet capture provider
// (Microsoft-Windows-NDIS-PacketCapture, the same component `netsh trace capture=yes` uses; no
// third-party driver). Frames are parsed in user mode and attributed to a process through the
// FlowIndex that the kernel-ETW consumer fills from TcpIp/UdpIp events.
//
//   * own ETW session: a packet flood can lose packet events, never the core telemetry
//   * attribution runs 1.5 s after arrival, so the TcpIp connect that names the owner has been
//     processed (the two sessions deliver independently)
//   * payload is emitted as TGC_CONTENT (Method PACKET_OUT/IN, ObjectKey = FlowId, Offset = byte
//     offset in that direction), capped per packet and per flow direction
//   * loopback traffic never reaches NDIS and is not captured (TcpIp events still describe it)
#pragma once
#include "common.h"
#include "flow_index.h"
#include <evntrace.h>
#include <evntcons.h>
#include <deque>
#include <unordered_map>
#include <unordered_set>

namespace tgc {

struct PacketOptions {
    bool enabled = true;
    uint32_t snapBytes = 512;                  // payload kept per packet
    uint32_t perFlowDirectionBytes = 256 * 1024;
    uint32_t unattributedPerSecond = 200;      // payload packets with no known owner
};

class PacketCapture {
public:
    PacketCapture(BatchingSink& sink, FlowIndex& flows, PacketOptions opt) : sink_(sink), flows_(flows), opt_(opt) {}
    ~PacketCapture() { Stop(); }
    bool Start(std::wstring& err);
    void Stop();
    bool Running() const { return running_; }
    void FillStats(TGC_SENSOR_STATS* s);

    struct Pkt {
        ULONGLONG arrival = 0;
        int64_t ts = 0;
        TGC_NET_TUPLE t{};                    // as seen on the wire: Local = source, Remote = destination
        uint32_t payloadLen = 0;              // from the IP header
        std::vector<uint8_t> payload;         // first snapBytes actually present in the frame
    };
    // Ethernet (optionally 802.1Q) or native 802.11 + LLC/SNAP, then IPv4/IPv6, then TCP/UDP.
    // Public so the parser can be unit-tested without a capture session.
    static bool ParseFrame(const uint8_t* f, size_t n, uint32_t snapBytes, Pkt& p);

private:
    static void WINAPI EventThunk(PEVENT_RECORD rec);
    void OnEvent(const EVENT_RECORD* rec);
    void Processor();
    void Emit(const Pkt& p, const FlowIndex::Owner& o, bool inbound, const TGC_NET_TUPLE& local, uint64_t offset);

    BatchingSink& sink_;
    FlowIndex& flows_;
    PacketOptions opt_;

    std::vector<uint8_t> props_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread consumer_, processor_;
    std::atomic<bool> running_{ false }, stop_{ false };

    std::mutex mu_;
    std::deque<Pkt> pending_;

    // consumer thread only
    std::unordered_set<uint64_t> recent_;     // duplicate suppression (a frame seen at two capture points)
    std::deque<uint64_t> recentOrder_;
    // processor thread only
    std::unordered_map<uint64_t, uint64_t> streamBytes_;   // (flow, direction) -> bytes seen
    ULONGLONG unattribSecond_ = 0;
    uint32_t unattribCount_ = 0;

    std::atomic<uint64_t> frames_{ 0 }, payloadBytes_{ 0 }, unattributed_{ 0 }, unparsed_{ 0 };
};

} // namespace tgc
