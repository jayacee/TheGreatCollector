// tgc_client.cpp - reference consumer of \\.\pipe\TheGreatCollector.
//
// Authenticates the service (pinned identity key), decrypts frames and writes one JSON
// object per record to stdout (JSON Lines) - pipe into a SIEM shipper (Fluent Bit,
// Logstash, Splunk UF, Vector...) or a file.
//
//   TgcClient.exe [--key C:\ProgramData\TheGreatCollector\pipe_identity.pub] [--stats]
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../common/secure_channel.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <sddl.h>
#include <wincrypt.h>
#include <combaseapi.h>
#include <cstdio>
#include <map>
#include <string>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")

namespace {

std::string Utf8(std::wstring_view w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

class Json {
public:
    Json& K(const char* k) { if (!first_) s_ += ','; first_ = false; s_ += '"'; s_ += k; s_ += "\":"; return *this; }
    Json& N(uint64_t v) { s_ += std::to_string(v); return *this; }
    Json& I(int64_t v) { s_ += std::to_string(v); return *this; }
    Json& Hex(uint64_t v) { char b[24]; sprintf_s(b, "\"0x%llx\"", (unsigned long long)v); s_ += b; return *this; }
    Json& S(std::string_view v) {
        s_ += '"';
        for (unsigned char c : v) {
            switch (c) {
            case '"': s_ += "\\\""; break;
            case '\\': s_ += "\\\\"; break;
            case '\n': s_ += "\\n"; break;
            case '\r': s_ += "\\r"; break;
            case '\t': s_ += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); s_ += b; }
                else s_ += (char)c;
            }
        }
        s_ += '"';
        return *this;
    }
    Json& W(std::wstring_view v) { return S(Utf8(v)); }
    Json& B64(const uint8_t* p, uint32_t n) {
        if (!p || !n) return S("");
        DWORD len = 0;
        CryptBinaryToStringA(p, n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &len);
        std::string out(len, '\0');
        CryptBinaryToStringA(p, n, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &len);
        out.resize(len);
        return S(out);
    }
    Json& HexBytes(const uint8_t* p, size_t n) {
        static const char* h = "0123456789abcdef";
        std::string out;
        for (size_t i = 0; i < n; i++) { out += h[p[i] >> 4]; out += h[p[i] & 15]; }
        return S(out);
    }
    std::string Done() { return "{" + s_ + "}"; }
private:
    std::string s_;
    bool first_ = true;
};

struct Rec {
    const uint8_t* base;
    uint32_t size;
    std::wstring Str(const TGC_VAR& v) const {
        if (!v.Length || v.Offset < sizeof(TGC_EVENT_HEADER) || v.Offset > size || v.Length > size - v.Offset) return {};
        return std::wstring(reinterpret_cast<const wchar_t*>(base + v.Offset), v.Length / 2);
    }
    bool Bytes(const TGC_VAR& v, const uint8_t*& p, uint32_t& n) const {
        p = nullptr; n = 0;
        if (!v.Length || v.Offset < sizeof(TGC_EVENT_HEADER) || v.Offset > size || v.Length > size - v.Offset) return false;
        p = base + v.Offset; n = v.Length;
        return true;
    }
};

std::string Ip(const uint8_t a[16], uint16_t af) {
    char buf[64] = {};
    InetNtopA(af == 23 ? AF_INET6 : AF_INET, a, buf, sizeof(buf));
    return buf;
}

void Tuple(Json& j, const TGC_NET_TUPLE& t) {
    j.K("proto").N(t.Protocol).K("dir").S(t.Direction ? "in" : "out")
     .K("laddr").S(Ip(t.LocalAddress, t.AddressFamily)).K("lport").N(t.LocalPort)
     .K("raddr").S(Ip(t.RemoteAddress, t.AddressFamily)).K("rport").N(t.RemotePort);
}

std::string Sid(const Rec& r, const TGC_VAR& v) {
    const uint8_t* p; uint32_t n;
    if (!r.Bytes(v, p, n) || n < 8) return {};
    std::vector<uint8_t> copy(p, p + n);
    if (!IsValidSid(copy.data()) || GetLengthSid(copy.data()) > n) return {};
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(copy.data(), &s)) return {};
    std::string out = Utf8(s);
    LocalFree(s);
    return out;
}

void Data(Json& j, const Rec& r, const char* key, const TGC_VAR& v) {
    const uint8_t* p; uint32_t n;
    if (r.Bytes(v, p, n) && n) j.K(key).B64(p, n);
}

const char* TypeName(uint16_t t) {
    switch (t) {
    case TGC_EV_PROCESS_CREATE: return "process_create";  case TGC_EV_PROCESS_EXIT: return "process_exit";
    case TGC_EV_THREAD_CREATE: return "thread_create";    case TGC_EV_THREAD_EXIT: return "thread_exit";
    case TGC_EV_IMAGE_LOAD: return "image_load";          case TGC_EV_HANDLE_OP: return "handle_op";
    case TGC_EV_FILE_CREATE: return "file_create";        case TGC_EV_FILE_READ: return "file_read";
    case TGC_EV_FILE_WRITE: return "file_write";          case TGC_EV_FILE_SETINFO: return "file_setinfo";
    case TGC_EV_FILE_CLEANUP: return "file_close";        case TGC_EV_FILE_SECTION: return "file_section";
    case TGC_EV_REGISTRY: return "registry";              case TGC_EV_NET_CONNECTION: return "net_connection";
    case TGC_EV_NET_DATA: return "net_data";              case TGC_EV_NET_FLOW_END: return "net_flow_end";
    case TGC_EV_IMAGE_ANALYSIS: return "image_analysis";  case TGC_EV_POLICY_DECISION: return "policy_decision";
    case TGC_EV_SNAP_PROCESS: return "snap_process";      case TGC_EV_SNAP_MODULE: return "snap_module";
    case TGC_EV_SNAP_HANDLE: return "snap_handle";        case TGC_EV_SNAP_SOCKET: return "snap_socket";
    case TGC_EV_SNAP_MEMREGION: return "snap_memregion";  case TGC_EV_ETW: return "etw";
    case TGC_EV_SENSOR_STATS: return "sensor_stats";      case TGC_EV_COVERAGE: return "coverage";
    case TGC_EV_CONTENT: return "content";              case TGC_EV_USN: return "usn";
    case TGC_EV_SCRIPT: return "script";                case TGC_EV_DNS: return "dns";
    case TGC_EV_TASK: return "task";                    case TGC_EV_AGGREGATE: return "aggregate";
    default: return "unknown";
    }
}

template <class T> const T* As(const Rec& r) { return r.size >= sizeof(T) ? reinterpret_cast<const T*>(r.base) : nullptr; }

std::string ToJson(const Rec& r) {
    auto* h = reinterpret_cast<const TGC_EVENT_HEADER*>(r.base);
    Json j;
    const char* src = (h->Flags & TGC_EVF_SRC_PACKET) ? "packet" : (h->Flags & TGC_EVF_SRC_ETW) ? "etw" : (h->Flags & TGC_EVF_SRC_INPROC) ? "inproc"
                    : (h->Flags & TGC_EVF_FROM_SERVICE) ? "svc" : "drv";
    j.K("type").S(TypeName(h->Type)).K("seq").N(h->Sequence).K("src").S(src)
     .K("ts").I(h->Timestamp).K("pid").N(h->ProcessId).K("tid").N(h->ThreadId).K("flags").Hex(h->Flags);

    switch (h->Type) {
    case TGC_EV_PROCESS_CREATE: if (auto e = As<TGC_PROCESS_CREATE>(r)) {
        j.K("ppid").N(e->ParentProcessId).K("creator_pid").N(e->CreatorProcessId).K("creator_tid").N(e->CreatorThreadId)
         .K("ppid_spoofed").N(e->ParentProcessId != e->CreatorProcessId).K("session").N(e->SessionId)
         .K("create_time").I(e->CreateTime).K("logon_id").Hex(e->AuthenticationId).K("integrity").Hex(e->IntegrityRid)
         .K("image").W(r.Str(e->ImagePath)).K("cmdline").W(r.Str(e->CommandLine)).K("user_sid").S(Sid(r, e->UserSid));
    } break;
    case TGC_EV_PROCESS_EXIT: if (auto e = As<TGC_PROCESS_EXIT>(r)) j.K("exit_status").Hex((uint32_t)e->ExitStatus).K("create_time").I(e->CreateTime); break;
    case TGC_EV_THREAD_CREATE: case TGC_EV_THREAD_EXIT: if (auto e = As<TGC_THREAD_EVENT>(r)) {
        j.K("creator_pid").N(e->CreatorProcessId).K("creator_tid").N(e->CreatorThreadId).K("start").Hex(e->StartAddress)
         .K("remote").N((e->ThreadFlags & TGC_THF_REMOTE) != 0).K("initial").N((e->ThreadFlags & TGC_THF_INITIAL) != 0);
    } break;
    case TGC_EV_IMAGE_LOAD: if (auto e = As<TGC_IMAGE_LOAD>(r)) {
        j.K("base").Hex(e->ImageBase).K("size").N(e->ImageSize).K("sig_level").N(e->SignatureLevel)
         .K("sig_type").N(e->SignatureType).K("kernel").N(e->SystemModeImage).K("path").W(r.Str(e->ImagePath));
    } break;
    case TGC_EV_HANDLE_OP: if (auto e = As<TGC_HANDLE_OP>(r)) {
        j.K("target_pid").N(e->TargetProcessId).K("target_tid").N(e->TargetThreadId)
         .K("object").S(e->ObjectKind == TGC_OBJ_PROCESS ? "process" : "thread")
         .K("op").S(e->Operation == TGC_HOP_CREATE ? "open" : e->Operation == TGC_HOP_DUP ? "dup" : e->Operation == TGC_HOP_TERMINATE ? "terminate"
                    : e->Operation == TGC_HOP_SET_CONTEXT ? "set_context" : "?")
         .K("access").Hex(e->OriginalDesiredAccess).K("access_granted_req").Hex(e->DesiredAccess)
         .K("dup_src_pid").N(e->DupSourceProcessId).K("dup_dst_pid").N(e->DupTargetProcessId);
        if (r.size >= offsetof(TGC_HANDLE_OP, Api) + sizeof(UINT32)) {
            static const char* apis[] = { "ob_callback", "?", "TerminateProcess", "?", "SetThreadContext", "OpenProcess", "OpenThread" };
            j.K("status").Hex((uint32_t)e->Status).K("api").S(e->Api < 7 ? apis[e->Api] : "?");
        }
        if (r.size >= sizeof(TGC_HANDLE_OP)) { std::wstring img = r.Str(e->TargetImage); if (!img.empty()) j.K("target_image").W(img); }
    } break;
    case TGC_EV_FILE_CREATE: if (auto e = As<TGC_FILE_CREATE>(r)) {
        j.K("file_key").N(e->FileKey).K("major").N(e->MajorFunction).K("access").Hex(e->DesiredAccess).K("share").Hex(e->ShareAccess)
         .K("options").Hex(e->CreateOptions).K("disposition").N(e->CreateDisposition).K("attrs").Hex(e->FileAttributes)
         .K("status").Hex((uint32_t)e->Status).K("info").N(e->Information).K("dev_type").N(e->VolumeDeviceType)
         .K("path").W(r.Str(e->FileName));
    } break;
    case TGC_EV_FILE_READ: case TGC_EV_FILE_WRITE: if (auto e = As<TGC_FILE_IO>(r)) {
        j.K("file_key").N(e->FileKey).K("offset").I(e->Offset).K("req_len").N(e->RequestedLength)
         .K("xfer_len").N(e->TransferredLength).K("status").Hex((uint32_t)e->Status).K("irp_flags").Hex(e->IrpFlags)
         .K("path").W(r.Str(e->FileName));
        Data(j, r, "data_b64", e->Data);
    } break;
    case TGC_EV_FILE_SETINFO: if (auto e = As<TGC_FILE_SETINFO>(r)) {
        j.K("file_key").N(e->FileKey).K("class").N(e->InfoClass).K("status").Hex((uint32_t)e->Status)
         .K("path").W(r.Str(e->FileName)).K("target").W(r.Str(e->TargetName));
        Data(j, r, "raw_b64", e->RawInfo);
    } break;
    case TGC_EV_FILE_CLEANUP: if (auto e = As<TGC_FILE_CLEANUP>(r)) {
        j.K("file_key").N(e->FileKey).K("bytes_read").N(e->BytesRead).K("bytes_written").N(e->BytesWritten)
         .K("reads").N(e->ReadOps).K("writes").N(e->WriteOps).K("fo_flags").Hex(e->FileObjectFlags)
         .K("delete_pending").N(e->DeletePending).K("path").W(r.Str(e->FileName));
    } break;
    case TGC_EV_FILE_SECTION: if (auto e = As<TGC_FILE_SECTION>(r)) {
        j.K("file_key").N(e->FileKey).K("sync_type").N(e->SyncType).K("protect").Hex(e->PageProtection).K("path").W(r.Str(e->FileName));
    } break;
    case TGC_EV_REGISTRY: if (auto e = As<TGC_REGISTRY_EVENT>(r)) {
        j.K("class").N(e->NotifyClass).K("status").Hex((uint32_t)e->Status).K("value_type").N(e->ValueType)
         .K("data_len").N(e->DataLength).K("key").W(r.Str(e->KeyPath)).K("value").W(r.Str(e->ValueName));
        Data(j, r, "data_b64", e->Data);
    } break;
    case TGC_EV_NET_CONNECTION: if (auto e = As<TGC_NET_CONNECTION>(r)) {
        static const char* kinds[] = { "?", "connect", "accept", "listen", "established" };
        j.K("kind").S(kinds[e->Kind < 5 ? e->Kind : 0]).K("flow_id").N(e->FlowId);
        Tuple(j, e->Tuple);
        j.K("app").W(r.Str(e->AppPath));
        if (r.size >= sizeof(TGC_NET_CONNECTION)) { std::wstring host = r.Str(e->RemoteHost); if (!host.empty()) j.K("rhost").W(host); }
    } break;
    case TGC_EV_NET_DATA: if (auto e = As<TGC_NET_DATA>(r)) {
        j.K("flow_id").N(e->FlowId).K("stream_offset").N(e->StreamOffset).K("direction").S(e->Direction == TGC_NETD_SEND ? "send" : "recv")
         .K("indicated").N(e->IndicatedLength);
        Tuple(j, e->Tuple);
        Data(j, r, "data_b64", e->Data);
    } break;
    case TGC_EV_NET_FLOW_END: if (auto e = As<TGC_NET_FLOW_END>(r)) {
        j.K("flow_id").N(e->FlowId).K("bytes_sent").N(e->BytesSent).K("bytes_recv").N(e->BytesReceived).K("established").I(e->EstablishedTime);
        Tuple(j, e->Tuple);
    } break;
    case TGC_EV_IMAGE_ANALYSIS: if (auto e = As<TGC_IMAGE_ANALYSIS>(r)) {
        static const char* sig[] = { "unsigned", "valid", "invalid", "error" };
        j.K("path").W(r.Str(e->Path)).K("sha256").HexBytes(e->Sha256, 32).K("imphash").HexBytes(e->ImpHash, 16)
         .K("size").N(e->FileSize).K("signature").S(sig[e->SignatureStatus < 4 ? e->SignatureStatus : 3])
         .K("signer").W(r.Str(e->Signer)).K("signer_flags").Hex(e->SignerFlags).K("machine").Hex(e->Machine)
         .K("sections").N(e->NumberOfSections).K("rwx_sections").N(e->RwxSections).K("imports").N(e->ImportCount)
         .K("max_entropy").N(e->MaxSectionEntropyX100).K("pe_flags").Hex(e->PeFlags).K("compile_ts").N(e->TimeDateStamp)
         .K("suspicious_apis").W(r.Str(e->SuspiciousApis)).K("all_imports").W(r.Str(e->AllImports));
    } break;
    case TGC_EV_POLICY_DECISION: if (auto e = As<TGC_POLICY_DECISION>(r)) {
        static const char* tiers[] = { "full", "metadata", "excluded" };
        j.K("tier").S(tiers[e->Tier < 3 ? e->Tier : 0]).K("create_time").I(e->CreateTime).K("reason").W(r.Str(e->Reason));
    } break;
    case TGC_EV_SNAP_PROCESS: if (auto e = As<TGC_SNAP_PROCESS>(r)) {
        j.K("ppid").N(e->ParentProcessId).K("threads").N(e->ThreadCount).K("create_time").I(e->CreateTime)
         .K("session").N(e->SessionId).K("integrity").Hex(e->IntegrityRid).K("elevated").N(e->IsElevated).K("wow64").N(e->IsWow64)
         .K("image").W(r.Str(e->ImagePath)).K("cmdline").W(r.Str(e->CommandLine)).K("user_sid").S(Sid(r, e->UserSid));
    } break;
    case TGC_EV_SNAP_MODULE: if (auto e = As<TGC_SNAP_MODULE>(r)) j.K("base").Hex(e->Base).K("size").N(e->Size).K("path").W(r.Str(e->Path)); break;
    case TGC_EV_SNAP_HANDLE: if (auto e = As<TGC_SNAP_HANDLE>(r)) {
        j.K("handle").Hex(e->HandleValue).K("object").Hex(e->ObjectAddress).K("access").Hex(e->GrantedAccess)
         .K("type_index").N(e->ObjectTypeIndex).K("attrs").Hex(e->HandleAttributes).K("file_type").N(e->FileType)
         .K("object_type").W(r.Str(e->TypeName)).K("name").W(r.Str(e->ObjectName));
    } break;
    case TGC_EV_SNAP_SOCKET: if (auto e = As<TGC_SNAP_SOCKET>(r)) { j.K("state").N(e->State); Tuple(j, e->Tuple); } break;
    case TGC_EV_SNAP_MEMREGION: if (auto e = As<TGC_SNAP_MEMREGION>(r)) {
        j.K("base").Hex(e->BaseAddress).K("alloc_base").Hex(e->AllocationBase).K("size").N(e->RegionSize)
         .K("protect").Hex(e->Protect).K("alloc_protect").Hex(e->AllocationProtect).K("mem_type").Hex(e->Type)
         .K("unbacked_exec").N(e->Type == MEM_PRIVATE && (e->Protect & 0xF0)).K("mapped").W(r.Str(e->MappedFile));
        Data(j, r, "head_b64", e->Data);
    } break;
    case TGC_EV_ETW: if (auto e = As<TGC_ETW_EVENT>(r)) {
        wchar_t g[64];
        StringFromGUID2(e->ProviderId, g, 64);
        j.K("provider").W(g).K("event_id").N(e->EventId).K("version").N(e->Version).K("opcode").N(e->Opcode)
         .K("level").N(e->Level).K("task").N(e->Task).K("keyword").Hex(e->Keyword);
        Data(j, r, "payload_b64", e->UserData);
    } break;
    case TGC_EV_SENSOR_STATS: if (auto e = As<TGC_SENSOR_STATS>(r)) {
        j.K("drv_queued").N(e->DriverEventsQueued).K("drv_dropped").N(e->DriverEventsDropped)
         .K("drv_bytes_dropped").N(e->DriverBytesDropped).K("drv_queue_bytes").N(e->DriverQueueBytes)
         .K("svc_batches").N(e->ServiceEventsForwarded).K("pipe_dropped").N(e->PipeBatchesDropped)
         .K("pipe_clients").N(e->PipeClients).K("driver_connected").N(e->DriverConnected)
         .K("mode").S(e->SensorMode == TGC_MODE_USERMODE ? "usermode" : "driver");
        if (e->SensorMode == TGC_MODE_USERMODE)
            j.K("etw_session_running").N(e->EtwSessionRunning).K("etw_events").N(e->EtwEventsProcessed)
             .K("etw_events_lost").N(e->EtwEventsLost).K("etw_buffers_lost").N(e->EtwBuffersLost)
             .K("etw_records").N(e->EtwRecordsEmitted).K("etw_decode_failures").N(e->EtwDecodeFailures)
             .K("etw_ops_without_status").N(e->EtwOpsWithoutStatus).K("etw_session_restarts").N(e->EtwSessionRestarts)
             .K("content_captured").N(e->ContentCaptured).K("content_unavailable").N(e->ContentUnavailable)
             .K("content_bytes").N(e->ContentBytes).K("content_queue_dropped").N(e->ContentQueueDropped)
             .K("usn_records").N(e->UsnRecords).K("packet_capture_running").N(e->PacketCaptureRunning)
             .K("packet_frames").N(e->PacketFrames).K("packet_payload_bytes").N(e->PacketPayloadBytes)
             .K("packet_unattributed").N(e->PacketUnattributed).K("packet_events_lost").N(e->PacketEventsLost);
        j.K("spool_bytes").N(e->SpoolBytes).K("spool_written").N(e->SpoolBatchesWritten)
         .K("spool_replayed").N(e->SpoolBatchesReplayed).K("spool_bytes_dropped").N(e->SpoolBytesDropped)
         .K("etw_decoded").N(e->EtwDecoded).K("aggregated_suppressed").N(e->AggregatedSuppressed).K("aggregate_records").N(e->AggregateRecords);
    } break;
    case TGC_EV_CONTENT: if (auto e = As<TGC_CONTENT>(r)) {
        static const char* methods[] = { "?", "read_reread", "write_at_close", "file_hash", "packet_out", "packet_in" };
        static const char* results[] = { "ok", "sharing_violation", "gone", "over_budget", "access_denied", "changed_since",
                                         "too_large", "io_error", "duplicate", "not_local" };
        j.K("method").S(e->Method < 6 ? methods[e->Method] : "?").K("result").S(e->Result < 10 ? results[e->Result] : "?")
         .K("ref_seq").N(e->RefSequence).K("object_key").N(e->ObjectKey).K("offset").I(e->Offset)
         .K("op_len").N(e->OpLength).K("last_write").I(e->LastWriteTime);
        bool anySha = false;
        for (uint8_t b : e->Sha256) anySha |= b != 0;
        if (anySha) j.K("sha256").HexBytes(e->Sha256, 32);
        if (e->Method == TGC_CM_PACKET_OUT || e->Method == TGC_CM_PACKET_IN) Tuple(j, e->Tuple);
        else j.K("path").W(r.Str(e->Name));
        Data(j, r, "data_b64", e->Data);
    } break;
    case TGC_EV_SCRIPT: if (auto e = As<TGC_SCRIPT>(r)) {
        bool amsi = e->Source == TGC_SCRIPT_AMSI;
        j.K("engine").S(amsi ? "amsi" : "powershell");   // not "source": that is a viewer column
        if (amsi) {
            j.K("app").W(r.Str(e->Id)).K("name").W(r.Str(e->Name)).K("scan_result").N(e->ScanResult)
             .K("detected").N(e->ScanResult >= 32768).K("content_size").N(e->ContentSize).K("original_size").N(e->OriginalSize)
             .K("filtered").N(e->Filtered);
            Data(j, r, "data_b64", e->Text);                 // the scanned bytes as the host submitted them
            j.K("text").W(r.Str(e->Text));                    // most AMSI hosts submit UTF-16 script text
        } else {
            j.K("part").N(e->Part).K("parts").N(e->Parts).K("script_id").W(r.Str(e->Id)).K("path").W(r.Str(e->Name))
             .K("text").W(r.Str(e->Text));
        }
    } break;
    case TGC_EV_DNS: if (auto e = As<TGC_DNS>(r)) {
        j.K("name").W(r.Str(e->Name)).K("query_type").N(e->QueryType).K("status").N((uint32_t)e->Status)
         .K("options").Hex(e->Options).K("results").W(r.Str(e->Results));
    } break;
    case TGC_EV_TASK: if (auto e = As<TGC_TASK>(r)) {
        static const char* actions[] = { "?", "registered", "updated", "deleted", "launched" };
        j.K("action").S(e->Action < 5 ? actions[e->Action] : "?").K("task").W(r.Str(e->TaskName)).K("user").W(r.Str(e->User))
         .K("path").W(r.Str(e->Path)).K("task_pid").N(e->TaskProcessId);
    } break;
    case TGC_EV_AGGREGATE: if (auto e = As<TGC_AGGREGATE>(r)) {
        j.K("record_type").S(TypeName((uint16_t)e->RecordType)).K("operation").N(e->Operation).K("status").Hex((uint32_t)e->Status)
         .K("count").N(e->Count).K("first").I(e->FirstTime).K("last").I(e->LastTime).K("window_start").I(e->WindowStart)
         .K("target_pid").N(e->Target).K("access").Hex(e->Access).K("key").W(r.Str(e->Key)).K("value").W(r.Str(e->Name));
        bool anyGuid = e->Provider.Data1 || e->Provider.Data2 || e->Provider.Data3;
        if (anyGuid) { wchar_t g[64]; StringFromGUID2(e->Provider, g, 64); j.K("provider").W(g); }
    } break;
    case TGC_EV_USN: if (auto e = As<TGC_USN_EVENT>(r)) {
        j.K("usn").I((int64_t)e->Usn).K("file_ref").Hex(e->FileReference).K("parent_ref").Hex(e->ParentReference)
         .K("reason").Hex(e->Reason).K("source_info").Hex(e->SourceInfo).K("attrs").Hex(e->FileAttributes)
         .K("gap").N((e->Flags & TGC_USNF_GAP) != 0).K("resumed").N((e->Flags & TGC_USNF_RESUMED) != 0)
         .K("volume").W(r.Str(e->Volume)).K("name").W(r.Str(e->FileName));
    } break;
    case TGC_EV_COVERAGE: if (auto e = As<TGC_COVERAGE>(r)) {
        static const char* inj[] = { "not_available", "injected", "not_eligible", "refused" };
        j.K("create_time").I(e->CreateTime).K("start_key").N(e->ProcessStartKey)
         .K("kernel_etw").N((e->Sources & TGC_COV_KERNEL_ETW) != 0).K("file_content").N((e->Sources & TGC_COV_FILE_CONTENT) != 0)
         .K("net_content").N((e->Sources & TGC_COV_NET_CONTENT) != 0).K("inproc").N((e->Sources & TGC_COV_INPROC) != 0)
         .K("memscan").N((e->Sources & TGC_COV_MEMSCAN) != 0).K("inject_state").S(e->InjectState < 4 ? inj[e->InjectState] : "unknown")
         .K("injected_after_ms").N(e->InjectedAfterMs).K("existing").N(e->Existing)
         .K("cig").N((e->Mitigations & TGC_MIT_CIG) != 0).K("acg").N((e->Mitigations & TGC_MIT_ACG) != 0);
        if (e->ProtectionLevel != TGC_PROTECTION_UNKNOWN) j.K("protection_level").Hex(e->ProtectionLevel);
        j.K("notes").W(r.Str(e->Notes));
    } break;
    }
    return j.Done();
}

std::vector<uint8_t> ReadAll(const std::wstring& path) {
    std::vector<uint8_t> v;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return v;
    DWORD size = GetFileSize(h, nullptr), n = 0;
    if (size && size < 4096) { v.resize(size); if (!ReadFile(h, v.data(), size, &n, nullptr) || n != size) v.clear(); }
    CloseHandle(h);
    return v;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring keyPath = L"C:\\ProgramData\\TheGreatCollector\\pipe_identity.pub";
    bool stats = false;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--key" && i + 1 < argc) keyPath = argv[++i];
        else if (a == L"--stats") stats = true;
    }

    auto pinned = ReadAll(keyPath);
    if (pinned.empty()) { fwprintf(stderr, L"cannot read pinned server key %s\n", keyPath.c_str()); return 2; }

    // SECURITY_IDENTIFICATION: even a fake server can only *identify* us, never impersonate us.
    HANDLE pipe = CreateFileW(TGC_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                              SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) { fwprintf(stderr, L"connect failed (%lu)\n", GetLastError()); return 3; }

    tgc::SecureChannel ch;
    std::wstring err;
    if (!ch.ClientHandshake(pipe, pinned, 0, err)) { fwprintf(stderr, L"handshake failed: %s\n", err.c_str()); return 4; }
    fwprintf(stderr, L"connected, server identity verified\n");

    std::map<uint16_t, uint64_t> counts;
    ULONGLONG lastStats = GetTickCount64();
    std::vector<uint8_t> frame;
    uint32_t type = 0;
    while (ch.Recv(pipe, type, frame)) {
        if (type != TGC_FRAME_EVENTS) continue;
        size_t off = 0;
        while (off + sizeof(TGC_EVENT_HEADER) <= frame.size()) {
            auto* h = reinterpret_cast<const TGC_EVENT_HEADER*>(frame.data() + off);
            if (h->Size < sizeof(TGC_EVENT_HEADER) || h->Size > frame.size() - off) break;
            if (stats) counts[h->Type]++;
            else { std::string line = ToJson(Rec{ frame.data() + off, h->Size }); line += '\n'; fwrite(line.data(), 1, line.size(), stdout); }
            off += h->Size;
        }
        if (stats && GetTickCount64() - lastStats > 5000) {
            lastStats = GetTickCount64();
            for (auto& [t, c] : counts) fprintf(stderr, "%-16s %llu\n", TypeName(t), (unsigned long long)c);
            fprintf(stderr, "----\n");
        }
    }
    fwprintf(stderr, L"stream ended (integrity failure or server closed)\n");
    CloseHandle(pipe);
    return 0;
}
