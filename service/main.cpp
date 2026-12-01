// main.cpp - TheGreatCollector collector service.
//
//   TheGreatCollector.exe              run as a Windows service (installed by install.ps1)
//   TheGreatCollector.exe --console    run in the foreground (elevated; for development)
//     options: --no-tiering  --no-handles  --no-memory  --no-etw  --snapshot-minutes N
//
// Data flow:
//   kernel driver --(filter port, 4 MiB batches)--> DriverLink --+--> PipeServer (as-is)
//                                                                 \-> Enrichment --> BatchingSink --> PipeServer
//   Snapshotter / EtwCollector / stats ------------------------------> BatchingSink --> PipeServer
//
// User-mode build (TGC_USERMODE_ONLY, TheGreatCollectorUM.vcxproj, no driver at all):
//   kernel ETW system logger --> KernelEtwCollector --+--> BatchingSink --> PipeServer
//                                                     \-> Enrichment (policy -> KernelEtwCollector)
//     options: --no-file-io  --no-registry  --no-registry-reads  --no-network  --no-net-packets
//              --no-file-content  --no-packets  --no-usn  --usn-all  --no-spool  --no-aggregate
#include "common.h"
#include "spool.h"
#include "aggregator.h"
#ifdef TGC_USERMODE_ONLY
#include "kernel_etw.h"
#include "packet_capture.h"
#include "usn.h"
#else
#include "driver_link.h"
#endif
#include "enrichment.h"
#include "etw_collector.h"
#include "pipe_server.h"
#include "snapshot.h"
#include <cstdarg>
#include <share.h>
#include <shlobj.h>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")

namespace tgc {

static std::mutex gLogMu;
static FILE* gLogFile = nullptr;
static bool gConsole = false;

void Log(const wchar_t* fmt, ...) {
    wchar_t msg[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _TRUNCATE, fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    std::lock_guard lk(gLogMu);
    if (gConsole) fwprintf(stderr, L"%02u:%02u:%02u.%03u %s\n", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, msg);
    if (gLogFile) { fwprintf(gLogFile, L"%04u-%02u-%02u %02u:%02u:%02u %s\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg); fflush(gLogFile); }
}

struct Options {
    bool console = false;
    PolicyOptions policy;
    SnapshotOptions snapshot;
    bool etw = true;
    bool spool = true;
    bool aggregate = true;
#ifdef TGC_USERMODE_ONLY
    KernelEtwOptions kernel;
    ContentOptions content;
    PacketOptions packets;
    UsnOptions usn;
#endif
};

static bool EnablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{ 1 };
    bool ok = LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid);
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    ok = ok && AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static std::wstring DataDir() {
    PWSTR pd = nullptr;
    std::wstring dir = L"C:\\ProgramData";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd))) { dir = pd; CoTaskMemFree(pd); }
    dir += L"\\TheGreatCollector";
    SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
    return dir;
}

#ifndef TGC_USERMODE_ONLY
static TGC_CONFIG DefaultCaptureConfig() {
    TGC_CONFIG c{};
    c.EnableMask = TGC_EN_ALL;
    c.DefaultTier = TGC_TIER_FULL;
    c.FileReadCaptureBytes = 4096;
    c.FileWriteCaptureBytes = 4096;
    c.SetInfoCaptureBytes = 1024;
    c.RegistryCaptureBytes = 4096;
    c.NetCapturePerPacketBytes = 4096;
    c.NetCapturePerFlowBytes = 256 * 1024;
    c.MaxQueueBytes = 128ull << 20;
    return c;
}
#endif

class App {
public:
    explicit App(Options o) : opt_(std::move(o)) {}

    bool Run(HANDLE stopEvent) {
        std::wstring dir = DataDir();
        // _wfopen_s opens exclusively; share reads so admins can tail the log while the service runs.
        gLogFile = _wfsopen((dir + L"\\collector.log").c_str(), L"a, ccs=UTF-8", _SH_DENYWR);
        #ifdef TGC_USERMODE_ONLY
        Log(L"TheGreatCollector starting (protocol v%u, user-mode sensor: kernel ETW, no driver)", TGC_PROTOCOL_VERSION);
#else
        Log(L"TheGreatCollector starting (protocol v%u, kernel driver sensor)", TGC_PROTOCOL_VERSION);
#endif

        if (!EnablePrivilege(SE_DEBUG_NAME)) Log(L"warning: SeDebugPrivilege unavailable - snapshots will be partial");
        EnablePrivilege(SE_SECURITY_NAME);
        EnablePrivilege(SE_SYSTEM_PROFILE_NAME);     // kernel ETW sessions
        EnablePrivilege(SE_BACKUP_NAME);             // content re-reads regardless of file DACLs (read-only)

        // Encrypted spool: what is produced while no consumer is connected (start-up snapshots
        // included) is kept and replayed to the next consumer.
        Spool spool;
        std::wstring spoolErr;
        bool spoolOk = opt_.spool && spool.Open(dir + L"\\spool", 2ull << 30, spoolErr);
        if (opt_.spool && !spoolOk) Log(L"warning: spool disabled: %s", spoolErr.c_str());

        PipeServerOptions po;
        po.publicKeyPath = dir + L"\\pipe_identity.pub";
        if (spoolOk) po.spool = &spool;
#ifdef TGC_USERMODE_ONLY
        // The collector is built after the pipe (it needs the sink): reach it through a pointer.
        std::atomic<KernelEtwCollector*> kernelPtr{ nullptr };
        po.onClient = [&kernelPtr](uint32_t pid, bool connected) {
            if (auto* k = kernelPtr.load()) k->SetConsumer(pid, connected);
        };
#endif
        PipeServer pipe(po);
        std::wstring err;
        if (!pipe.Start(err)) { Log(L"FATAL: pipe server: %s", err.c_str()); return false; }

        BatchingSink sink(pipe);
        Aggregator aggregator(opt_.aggregate);
        DnsCache dnsCache;
#ifdef TGC_USERMODE_ONLY
        KernelEtwCollector kernel(sink, opt_.kernel);
        kernelPtr = &kernel;
        Enrichment enrich(sink, kernel, opt_.policy);
        kernel.SetEnrichment(&enrich);
        kernel.SetAggregator(&aggregator);
        kernel.SetDnsCache(&dnsCache);
        enrich.Start(2);

        // Phase 2 content: file bytes read back from disk, network payload from NDIS capture.
        ContentReconstructor content(sink, opt_.content);
        if (opt_.content.enabled) { content.Start(4); kernel.SetContent(&content); }
        FlowIndex flowIndex;
        PacketCapture packets(sink, flowIndex, opt_.packets);
        if (opt_.packets.enabled) {
            if (packets.Start(err)) kernel.SetFlowIndex(&flowIndex);
            else Log(L"packet capture disabled: %s", err.c_str());
        }

        if (!kernel.Start(err)) {
            Log(L"FATAL: %s", err.c_str());
            packets.Stop();
            content.Stop();
            enrich.Stop();
            sink.Stop();
            pipe.Stop();
            return false;
        }
        UsnJournalReader usn(sink, dir + L"\\usn_state.txt", opt_.usn);
        usn.Start();
#else
        Enrichment* enrichPtr = nullptr;   // set before the reader thread starts

        DriverLink link(DefaultCaptureConfig(),
            [&](const TGC_EVENT_HEADER* rec) { if (enrichPtr) enrichPtr->OnDriverRecord(rec); },
            [&](Batch b) { pipe.Publish(std::move(b)); });
        Enrichment enrich(sink, link, opt_.policy);
        enrichPtr = &enrich;
        enrich.Start(2);
        link.Start();
#endif

        EtwCollector etw(sink, &aggregator, &dnsCache);
        if (opt_.etw && !etw.Start(err)) Log(L"ETW collector disabled: %s", err.c_str());

        Snapshotter snap(sink, &enrich, opt_.snapshot);
        snap.Start();

        // Sensor health every 10 s: lets the SIEM tell "quiet host" from "broken sensor".
        while (WaitForSingleObject(stopEvent, 10000) == WAIT_TIMEOUT) {
            std::vector<uint8_t> out;
            RecordBuilder b(out);
            auto* s = b.Begin<TGC_SENSOR_STATS>(TGC_EV_SENSOR_STATS, GetCurrentProcessId());
#ifdef TGC_USERMODE_ONLY
            kernel.Watchdog(s);
            s->ContentCaptured = content.captured;
            s->ContentUnavailable = content.unavailable;
            s->ContentBytes = content.bytesRead;
            s->ContentQueueDropped = content.queueDropped;
            s->UsnRecords = usn.records;
            packets.FillStats(s);
#else
            const auto& t = link.Totals();
            s->DriverEventsQueued = t.queued;
            s->DriverEventsDropped = t.dropped;
            s->DriverBytesDropped = t.bytesDropped;
            s->DriverQueueBytes = t.queueBytes;
            s->DriverConnected = t.connected ? 1 : 0;
            s->SensorMode = TGC_MODE_DRIVER;
#endif
            s->ServiceEventsForwarded = sink.RecordsForwarded();
            s->PipeBatchesDropped = pipe.DroppedBatches();
            s->PipeClients = pipe.ClientCount();
            s->EtwDecoded = etw.decoded;
            s->AggregatedSuppressed = aggregator.suppressed;
            s->AggregateRecords = aggregator.records;
            s->SpoolBytes = spool.bytesOnDisk;
            s->SpoolBatchesWritten = spool.batchesWritten;
            s->SpoolBatchesReplayed = spool.batchesReplayed;
            s->SpoolBytesDropped = spool.bytesDropped;
            b.End();
            sink.Append(out);
        }

        Log(L"stopping");
        snap.Stop();
        etw.Stop();
#ifdef TGC_USERMODE_ONLY
        usn.Stop();
        kernelPtr = nullptr;
        kernel.Stop();                 // no more content requests after this
        kernel.SetEnrichment(nullptr);
        packets.Stop();
        content.Stop();
        enrich.Stop();
#else
        link.Stop();
        enrichPtr = nullptr;
        enrich.Stop();
#endif
        sink.Stop();
        pipe.Stop();
        return true;
    }

private:
    Options opt_;
};

// ---- service plumbing ---------------------------------------------------------------
static SERVICE_STATUS_HANDLE gStatusHandle;
static SERVICE_STATUS gStatus{ SERVICE_WIN32_OWN_PROCESS };
static HANDLE gStopEvent;
static Options gOptions;

static void SetState(DWORD state, DWORD exitCode = 0) {
    gStatus.dwCurrentState = state;
    gStatus.dwWin32ExitCode = exitCode;
    gStatus.dwControlsAccepted = (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    gStatus.dwWaitHint = (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? 30000 : 0;
    SetServiceStatus(gStatusHandle, &gStatus);
}

static DWORD WINAPI ServiceCtrl(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        SetState(SERVICE_STOP_PENDING);
        SetEvent(gStopEvent);
        return NO_ERROR;
    }
    return ctrl == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI ServiceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerExW(L"TheGreatCollector", ServiceCtrl, nullptr);
    if (!gStatusHandle) return;
    SetState(SERVICE_START_PENDING);
    SetState(SERVICE_RUNNING);
    App app(gOptions);
    bool ok = app.Run(gStopEvent);
    SetState(SERVICE_STOPPED, ok ? 0 : ERROR_SERVICE_SPECIFIC_ERROR);
}

static BOOL WINAPI ConsoleCtrl(DWORD) { SetEvent(gStopEvent); return TRUE; }

} // namespace tgc

int wmain(int argc, wchar_t** argv) {
    using namespace tgc;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--console") gOptions.console = true;
        else if (a == L"--no-tiering") gOptions.policy.tieringEnabled = false;
        else if (a == L"--no-handles") gOptions.snapshot.handles = false;
        else if (a == L"--no-memory") gOptions.snapshot.memory = false;
        else if (a == L"--all-memory") gOptions.snapshot.allMemoryRegions = true;
        else if (a == L"--no-etw") gOptions.etw = false;
        else if (a == L"--no-spool") gOptions.spool = false;
        else if (a == L"--no-aggregate") gOptions.aggregate = false;
#ifdef TGC_USERMODE_ONLY
        else if (a == L"--no-file-io") gOptions.kernel.fileIo = false;
        else if (a == L"--no-registry") gOptions.kernel.registry = false;
        else if (a == L"--no-registry-reads") gOptions.kernel.registryReads = false;
        else if (a == L"--no-network") gOptions.kernel.network = false;
        else if (a == L"--no-net-packets") gOptions.kernel.netPerPacket = false;
        else if (a == L"--no-file-content") gOptions.content.enabled = false;
        else if (a == L"--no-packets") gOptions.packets.enabled = false;
        else if (a == L"--no-usn") gOptions.usn.enabled = false;
        else if (a == L"--usn-all") gOptions.usn.closeOnly = false;
#endif
        else if (a == L"--snapshot-minutes" && i + 1 < argc) gOptions.snapshot.intervalMinutes = (uint32_t)_wtoi(argv[++i]);
    }
    if (gOptions.snapshot.intervalMinutes == 0) gOptions.snapshot.intervalMinutes = 15;
    gStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    if (gOptions.console) {
        gConsole = true;
        SetConsoleCtrlHandler(ConsoleCtrl, TRUE);
        App app(gOptions);
        return app.Run(gStopEvent) ? 0 : 1;
    }
    SERVICE_TABLE_ENTRYW table[] = { { const_cast<LPWSTR>(L"TheGreatCollector"), ServiceMain }, { nullptr, nullptr } };
    if (!StartServiceCtrlDispatcherW(table)) {
        fwprintf(stderr, L"Not started by the SCM. Use --console to run interactively.\n");
        return 1;
    }
    return 0;
}
