// etw_decoder.h - fast, version-tolerant field access for ETW events (classic MOF kernel
// events and manifest events alike).
//
// The schema of each (provider, event id, opcode, version) comes from TDH once and is cached.
// After that, every event is decoded by walking its payload with the cached property list:
// no per-event TDH call. Field layouts therefore follow whatever the running OS build
// declares, instead of hard-coded offsets that break across Windows versions.
#pragma once
#include "common.h"
#include <evntcons.h>
#include <tdh.h>
#include <unordered_map>

namespace tgc {

struct EtwField {
    const wchar_t* name = nullptr;     // points into the cached TRACE_EVENT_INFO
    const uint8_t* data = nullptr;
    uint32_t length = 0;
    uint16_t inType = 0;               // TDH_INTYPE_*
};

class EtwEvent {
public:
    static constexpr int kMaxFields = 48;

    const EtwField* Find(const wchar_t* name) const;
    bool Has(const wchar_t* name) const { return Find(name) != nullptr; }

    // Integer of any width/signedness (1/2/4/8 bytes, pointers included). def if missing.
    uint64_t U(const wchar_t* name, uint64_t def = 0) const;
    // UTF-16 string (null-terminated or counted), ANSI strings are widened.
    std::wstring Str(const wchar_t* name) const;
    // Raw bytes of a field (SID, binary address, ...).
    bool Bytes(const wchar_t* name, const uint8_t*& p, uint32_t& n) const;
    // SID from a TDH_INTYPE_SID or TDH_INTYPE_WBEMSID field (the TOKEN_USER prefix is skipped).
    bool Sid(const wchar_t* name, const uint8_t*& p, uint32_t& n) const;

    const EVENT_RECORD* rec = nullptr;
    uint32_t pointerSize = 8;
    bool complete = false;             // every property was walked
    int count = 0;
    EtwField fields[kMaxFields];
};

class EtwDecoder {
public:
    ~EtwDecoder();
    // false only when TDH has no schema at all. A partial decode (unsupported field type)
    // returns true with out.complete == false and the fields before the problem filled in.
    bool Decode(const EVENT_RECORD* rec, EtwEvent& out);
    uint64_t Failures() const { return failures_; }

private:
    struct Key {
        GUID provider;
        uint16_t id;
        uint8_t opcode, version;
        bool operator==(const Key& o) const {
            return id == o.id && opcode == o.opcode && version == o.version && IsEqualGUID(provider, o.provider);
        }
    };
    struct KeyHash {
        size_t operator()(const Key& k) const {
            const uint64_t* g = reinterpret_cast<const uint64_t*>(&k.provider);
            return std::hash<uint64_t>()(g[0] ^ (g[1] * 31) ^ ((uint64_t)k.id << 16) ^ ((uint64_t)k.opcode << 8) ^ k.version);
        }
    };
    const TRACE_EVENT_INFO* Schema(const EVENT_RECORD* rec);
    // Counts a partial decode and logs, once per event type, the field and the reason.
    bool Partial(const EVENT_RECORD* rec, const TRACE_EVENT_INFO* info, ULONG index, const char* why);

    std::unordered_map<Key, uint8_t*, KeyHash> cache_;   // nullptr = TDH has no schema
    uint64_t failures_ = 0;
    std::unordered_map<Key, bool, KeyHash> partialLogged_;
};

} // namespace tgc
