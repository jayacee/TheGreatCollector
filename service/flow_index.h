// flow_index.h - which process owns a network endpoint, shared between the kernel-ETW consumer
// (which learns it from TcpIp/UdpIp events) and packet capture (which needs it to attribute
// frames). TCP is keyed by the full local/remote tuple; UDP by local port, since a UDP socket
// talks to many peers.
#pragma once
#include "common.h"
#include <unordered_map>

namespace tgc {

class FlowIndex {
public:
    struct Owner {
        uint32_t pid = 0;
        uint64_t flowId = 0;
        bool content = true;          // false for METADATA-tier / excluded processes
    };

    // t is local-perspective (Local* = this machine); Direction is ignored.
    void SetTcp(const TGC_NET_TUPLE& t, const Owner& o) {
        std::lock_guard lk(mu_);
        Entry& e = tcp_[TcpKey(t)];
        e.owner = o;
        e.endedTick = 0;
    }
    // Keeps the entry for a grace period: FIN/ACK frames are processed after the disconnect event.
    void EndTcp(const TGC_NET_TUPLE& t) {
        std::lock_guard lk(mu_);
        auto it = tcp_.find(TcpKey(t));
        if (it != tcp_.end()) it->second.endedTick = GetTickCount64();
    }
    void SetUdp(uint16_t family, uint16_t localPort, const Owner& o) {
        std::lock_guard lk(mu_);
        Entry& e = udp_[((uint32_t)family << 16) | localPort];
        e.owner = o;
        e.endedTick = GetTickCount64();       // UDP has no close event: age out when idle
    }

    // Looks up t as given (local = t.Local*). Returns false when nothing owns it.
    bool Find(const TGC_NET_TUPLE& t, Owner& o) {
        std::lock_guard lk(mu_);
        if (t.Protocol == 6) {
            auto it = tcp_.find(TcpKey(t));
            if (it == tcp_.end()) return false;
            o = it->second.owner;
            return true;
        }
        auto it = udp_.find(((uint32_t)t.AddressFamily << 16) | t.LocalPort);
        if (it == udp_.end()) return false;
        o = it->second.owner;
        return true;
    }

    // Drops TCP flows closed more than 60 s ago and UDP ports idle for 10 min.
    void Sweep() {
        const ULONGLONG now = GetTickCount64();
        std::lock_guard lk(mu_);
        for (auto it = tcp_.begin(); it != tcp_.end();)
            it = (it->second.endedTick && now - it->second.endedTick > 60000) ? tcp_.erase(it) : std::next(it);
        for (auto it = udp_.begin(); it != udp_.end();)
            it = (now - it->second.endedTick > 600000) ? udp_.erase(it) : std::next(it);
        if (tcp_.size() > 500000) tcp_.clear();
    }

private:
    struct Entry { Owner owner; ULONGLONG endedTick = 0; };
    static std::string TcpKey(const TGC_NET_TUPLE& t) {
        TGC_NET_TUPLE k = t;
        k.Direction = 0;
        return std::string(reinterpret_cast<const char*>(&k), sizeof(k));
    }
    std::mutex mu_;
    std::unordered_map<std::string, Entry> tcp_;
    std::unordered_map<uint32_t, Entry> udp_;
};

} // namespace tgc
