// etw_decoder.cpp
#include "etw_decoder.h"
#include <combaseapi.h>

#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "ole32.lib")

namespace tgc {

EtwDecoder::~EtwDecoder() {
    for (auto& [k, v] : cache_) delete[] v;
}

const TRACE_EVENT_INFO* EtwDecoder::Schema(const EVENT_RECORD* rec) {
    const auto& d = rec->EventHeader.EventDescriptor;
    Key k{ rec->EventHeader.ProviderId, d.Id, d.Opcode, d.Version };
    auto it = cache_.find(k);
    if (it != cache_.end()) return reinterpret_cast<const TRACE_EVENT_INFO*>(it->second);

    ULONG size = 0;
    uint8_t* buf = nullptr;
    ULONG st = TdhGetEventInformation(const_cast<EVENT_RECORD*>(rec), 0, nullptr, nullptr, &size);
    if (st == ERROR_INSUFFICIENT_BUFFER && size) {
        buf = new uint8_t[size];
        st = TdhGetEventInformation(const_cast<EVENT_RECORD*>(rec), 0, nullptr, reinterpret_cast<PTRACE_EVENT_INFO>(buf), &size);
        if (st != ERROR_SUCCESS) { delete[] buf; buf = nullptr; }
    }
    if (!buf) {
        wchar_t g[64] = {};
        StringFromGUID2(k.provider, g, 64);
        Log(L"ETW: no schema for %s id=%u opcode=%u v%u (TDH %lu)", g, k.id, k.opcode, k.version, st);
    }
    cache_.emplace(k, buf);
    return reinterpret_cast<const TRACE_EVENT_INFO*>(buf);
}

static uint64_t ReadInt(const uint8_t* p, uint32_t n) {
    switch (n) {
    case 1: return *p;
    case 2: { uint16_t v; memcpy(&v, p, 2); return v; }
    case 4: { uint32_t v; memcpy(&v, p, 4); return v; }
    case 8: { uint64_t v; memcpy(&v, p, 8); return v; }
    default: return 0;
    }
}

bool EtwDecoder::Partial(const EVENT_RECORD* rec, const TRACE_EVENT_INFO* info, ULONG index, const char* why) {
    failures_++;
    const auto& d = rec->EventHeader.EventDescriptor;
    Key k{ rec->EventHeader.ProviderId, d.Id, d.Opcode, d.Version };
    if (!partialLogged_.emplace(k, true).second) return true;        // once per event type
    wchar_t g[64] = {};
    StringFromGUID2(k.provider, g, 64);
    const auto& pi = info->EventPropertyInfoArray[index];
    const wchar_t* field = reinterpret_cast<const wchar_t*>(reinterpret_cast<const uint8_t*>(info) + pi.NameOffset);
    Log(L"ETW: partial decode of %s id=%u opcode=%u v%u at field #%lu '%s' (in-type %u, %u payload bytes): %S",
        g, k.id, k.opcode, k.version, index, field, pi.nonStructType.InType, rec->UserDataLength, why);
    return true;
}

bool EtwDecoder::Decode(const EVENT_RECORD* rec, EtwEvent& out) {
    out.rec = rec;
    out.count = 0;
    out.complete = false;
    out.pointerSize = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    if (rec->EventHeader.Flags & EVENT_HEADER_FLAG_STRING_ONLY) { failures_++; return false; }

    const TRACE_EVENT_INFO* info = Schema(rec);
    if (!info) { failures_++; return false; }

    const uint8_t* base = static_cast<const uint8_t*>(rec->UserData);
    const uint8_t* p = base;
    const uint8_t* end = base + rec->UserDataLength;
    uint64_t values[EtwEvent::kMaxFields] = {};    // integer values, for length/count parameters
    const ULONG top = info->TopLevelPropertyCount;
    const uint8_t* infoBytes = reinterpret_cast<const uint8_t*>(info);

    for (ULONG i = 0; i < top && i < (ULONG)EtwEvent::kMaxFields; i++) {
        const EVENT_PROPERTY_INFO& pi = info->EventPropertyInfoArray[i];
        if (pi.Flags & PropertyStruct) return Partial(rec, info, i, "struct property");           // not used by the events we consume
        const uint16_t inType = pi.nonStructType.InType;
        const size_t remain = (size_t)(end - p);

        uint32_t count = 1;
        if (pi.Flags & PropertyParamCount) count = pi.countPropertyIndex < i ? (uint32_t)values[pi.countPropertyIndex] : 0;
        else count = pi.count ? pi.count : 1;

        uint32_t paramLen = 0;
        bool hasParamLen = false;
        if (pi.Flags & PropertyParamLength) {
            if (pi.lengthPropertyIndex >= i) return Partial(rec, info, i, "length parameter after field");
            paramLen = (uint32_t)values[pi.lengthPropertyIndex];
            hasParamLen = true;
        }

        size_t len = 0;
        switch (inType) {
        case TDH_INTYPE_INT8: case TDH_INTYPE_UINT8: case TDH_INTYPE_ANSICHAR: len = 1; break;
        case TDH_INTYPE_INT16: case TDH_INTYPE_UINT16: case TDH_INTYPE_UNICODECHAR: len = 2; break;
        case TDH_INTYPE_INT32: case TDH_INTYPE_UINT32: case TDH_INTYPE_HEXINT32:
        case TDH_INTYPE_BOOLEAN: case TDH_INTYPE_FLOAT: len = 4; break;
        case TDH_INTYPE_INT64: case TDH_INTYPE_UINT64: case TDH_INTYPE_HEXINT64:
        case TDH_INTYPE_DOUBLE: case TDH_INTYPE_FILETIME: len = 8; break;
        case TDH_INTYPE_POINTER: case TDH_INTYPE_SIZET: len = out.pointerSize; break;
        case TDH_INTYPE_GUID: case TDH_INTYPE_SYSTEMTIME: len = 16; break;
        case TDH_INTYPE_UNICODESTRING:
            if (hasParamLen) len = (size_t)paramLen * 2;
            else if (pi.length) len = (size_t)pi.length * 2;
            else {   // null-terminated; an unterminated last string takes the rest of the payload
                const uint8_t* q = p;
                while (q + 1 < end && (q[0] | q[1])) q += 2;
                len = (q + 1 < end) ? (size_t)(q - p) + 2 : remain;
            }
            break;
        case TDH_INTYPE_ANSISTRING:
            if (hasParamLen) len = paramLen;
            else if (pi.length) len = pi.length;
            else {
                const uint8_t* q = p;
                while (q < end && *q) q++;
                len = (q < end) ? (size_t)(q - p) + 1 : remain;
            }
            break;
        case TDH_INTYPE_SID:
            if (remain < 8) return Partial(rec, info, i, "SID truncated");
            len = 8 + 4 * (size_t)p[1];
            break;
        case TDH_INTYPE_WBEMSID: {
            // TOKEN_USER (two pointers) followed by a SID, or a 4-byte zero when there is no SID.
            if (remain < 4) return Partial(rec, info, i, "WBEMSID truncated");
            if (ReadInt(p, 4) == 0) { len = 4; break; }
            size_t tok = 2 * (size_t)out.pointerSize;
            if (remain < tok + 8) return Partial(rec, info, i, "WBEMSID truncated");
            len = tok + 8 + 4 * (size_t)p[tok + 1];
            break;
        }
        case TDH_INTYPE_BINARY: case TDH_INTYPE_HEXDUMP:
            if (hasParamLen) len = paramLen;
            else if (pi.length) len = pi.length;
            else len = remain;                      // trailing blob
            break;
        default:
            return Partial(rec, info, i, "unsupported in-type");   // stop, keep what we have
        }

        // Arrays of fixed-size elements (strings arrays are not used by our events).
        if (count != 1) {
            if (inType == TDH_INTYPE_UNICODESTRING || inType == TDH_INTYPE_ANSISTRING ||
                inType == TDH_INTYPE_SID || inType == TDH_INTYPE_WBEMSID) return Partial(rec, info, i, "array of variable-size items");
            len *= count;
        }
        // Known MOF quirk: the classic TcpIp/UdpIp classes declare their last field (connid) as a
        // pointer, but 64-bit Windows logs it as 4 bytes. A trailing pointer with exactly 4 bytes
        // left is that case: take the 4 bytes rather than counting a decode failure.
        if (len > remain && i + 1 == top && count == 1 && remain == 4 &&
            (inType == TDH_INTYPE_POINTER || inType == TDH_INTYPE_SIZET)) len = 4;
        if (len > remain) return Partial(rec, info, i, "field longer than payload");

        EtwField& f = out.fields[out.count++];
        f.name = reinterpret_cast<const wchar_t*>(infoBytes + pi.NameOffset);
        f.data = p;
        f.length = (uint32_t)len;
        f.inType = inType;
        if (count == 1 && len <= 8 && inType != TDH_INTYPE_UNICODESTRING && inType != TDH_INTYPE_ANSISTRING)
            values[i] = ReadInt(p, (uint32_t)len);
        p += len;
    }
    out.complete = top <= (ULONG)EtwEvent::kMaxFields;
    if (!out.complete) failures_++;
    return true;
}

const EtwField* EtwEvent::Find(const wchar_t* name) const {
    for (int i = 0; i < count; i++)
        if (_wcsicmp(fields[i].name, name) == 0) return &fields[i];
    return nullptr;
}

uint64_t EtwEvent::U(const wchar_t* name, uint64_t def) const {
    const EtwField* f = Find(name);
    if (!f || !f->length || f->length > 8) return def;
    return ReadInt(f->data, f->length);
}

std::wstring EtwEvent::Str(const wchar_t* name) const {
    const EtwField* f = Find(name);
    if (!f || !f->length) return {};
    if (f->inType == TDH_INTYPE_ANSISTRING) {
        size_t n = f->length;
        while (n && f->data[n - 1] == 0) n--;
        std::wstring w;
        w.reserve(n);
        for (size_t i = 0; i < n; i++) w.push_back((wchar_t)f->data[i]);   // kernel image names are ASCII
        return w;
    }
    size_t n = f->length / 2;
    std::wstring w(n, L'\0');
    memcpy(w.data(), f->data, n * 2);
    while (!w.empty() && w.back() == 0) w.pop_back();
    return w;
}

bool EtwEvent::Bytes(const wchar_t* name, const uint8_t*& p, uint32_t& n) const {
    const EtwField* f = Find(name);
    if (!f) { p = nullptr; n = 0; return false; }
    p = f->data;
    n = f->length;
    return true;
}

bool EtwEvent::Sid(const wchar_t* name, const uint8_t*& p, uint32_t& n) const {
    p = nullptr; n = 0;
    const EtwField* f = Find(name);
    if (!f) return false;
    size_t skip = (f->inType == TDH_INTYPE_WBEMSID) ? 2 * (size_t)pointerSize : 0;
    if (f->length < skip + 8) return false;
    const uint8_t* sid = f->data + skip;
    uint32_t sidLen = 8 + 4 * (uint32_t)sid[1];
    if (sid[0] != 1 || sid[1] > 15 || skip + sidLen > f->length) return false;   // SID_REVISION, SID_MAX_SUB_AUTHORITIES
    p = sid;
    n = sidLen;
    return true;
}

} // namespace tgc
