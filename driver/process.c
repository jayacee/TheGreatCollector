/*
 * process.c - process / thread / image-load sensors.
 *
 * Malware-relevant signals captured here (kernel-observable, cannot be bypassed by
 * user-mode unhooking or direct syscalls):
 *   - PPID spoofing:     ParentProcessId != CreatorProcessId
 *   - Remote threads:    thread created by a different process (CreateRemoteThread,
 *                        NtCreateThreadEx, RtlCreateUserThread)
 *   - Thread start addr: user-mode resolves it; "not inside any image" => shellcode
 *   - Image loads:       DLLs from odd paths, unsigned drivers (BYOVD), reflective loaders
 *                        that later map a real file
 */
#include "tgc.h"

/* Exported by ntoskrnl; prototype absent from the 10.0.26100 km headers. */
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(_In_ HANDLE ThreadHandle, _In_ THREADINFOCLASS ThreadInformationClass,
                                                 _Out_writes_bytes_(ThreadInformationLength) PVOID ThreadInformation,
                                                 _In_ ULONG ThreadInformationLength, _Out_opt_ PULONG ReturnLength);

/* ---------------------------------------------------------------------------------
 * Process create / exit (PASSIVE_LEVEL; create runs in the creator's context)
 * ------------------------------------------------------------------------------- */
static VOID TgcProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UINT32 pid = HandleToULong(ProcessId);
    TGC_BUILDER b;

    if (CreateInfo) {
        INT64 createTime = PsGetProcessCreateTimeQuadPart(Process);
        UCHAR sid[SECURITY_MAX_SID_SIZE];
        ULONG sidLen = 0, sessionId = 0;
        UINT32 il = 0;
        LUID auth = { 0 };
        PACCESS_TOKEN token;
        PCUNICODE_STRING img = CreateInfo->ImageFileName;
        PCUNICODE_STRING cmd = CreateInfo->CommandLine;
        TGC_PROCESS_CREATE* ev;

        TgcProcInsert(pid, createTime);
        if (!TgcEnabled(TGC_EN_PROCESS)) return;

        token = PsReferencePrimaryToken(Process);
        if (token) {
            PTOKEN_USER tu = NULL;
            PTOKEN_MANDATORY_LABEL ml = NULL;
            if (NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID*)&tu)) && tu) {
                ULONG len = RtlLengthSid(tu->User.Sid);
                if (len <= sizeof(sid)) { RtlCopyMemory(sid, tu->User.Sid, len); sidLen = len; }
                ExFreePool(tu);
            }
            if (NT_SUCCESS(SeQueryInformationToken(token, TokenIntegrityLevel, (PVOID*)&ml)) && ml) {
                UCHAR n = *RtlSubAuthorityCountSid(ml->Label.Sid);
                if (n) il = *RtlSubAuthoritySid(ml->Label.Sid, n - 1);
                ExFreePool(ml);
            }
            (VOID)SeQueryAuthenticationIdToken(token, &auth);
            (VOID)SeQuerySessionIdToken(token, &sessionId);
            PsDereferencePrimaryToken(token);
        }

        ev = (TGC_PROCESS_CREATE*)TgcEventBegin(&b, TGC_EV_PROCESS_CREATE, sizeof(*ev),
                (img ? img->Length : 0) + (cmd ? cmd->Length : 0) + sidLen, pid, 0);
        if (ev == NULL) return;

        ev->ParentProcessId  = HandleToULong(CreateInfo->ParentProcessId);
        ev->CreatorProcessId = HandleToULong(CreateInfo->CreatingThreadId.UniqueProcess);
        ev->CreatorThreadId  = HandleToULong(CreateInfo->CreatingThreadId.UniqueThread);
        ev->SessionId        = sessionId;
        ev->CreateTime       = createTime;
        ev->AuthenticationId = ((UINT64)(UINT32)auth.HighPart << 32) | auth.LowPart;
        ev->IntegrityRid     = il;
        if (CreateInfo->IsSubsystemProcess) ev->ProcFlags |= TGC_PCF_SUBSYSTEM_PROCESS;
        if (CreateInfo->FileOpenNameAvailable) ev->ProcFlags |= TGC_PCF_FILE_OPEN_NAME_VALID;
        TgcEventPutString(&b, &ev->ImagePath, img);
        TgcEventPutString(&b, &ev->CommandLine, cmd);
        TgcEventPutBytes(&b, &ev->UserSid, sidLen ? sid : NULL, sidLen);
        TgcEventCommit(&b);
    } else {
        TGC_PROCESS_EXIT* ev;
        if (TgcEnabled(TGC_EN_PROCESS)) {
            ev = (TGC_PROCESS_EXIT*)TgcEventBegin(&b, TGC_EV_PROCESS_EXIT, sizeof(*ev), 0, pid, TgcCurrentTid());
            if (ev) {
                ev->ExitStatus = PsGetProcessExitStatus(Process);
                ev->CreateTime = PsGetProcessCreateTimeQuadPart(Process);
                TgcEventCommit(&b);
            }
        }
        TgcProcRemove(pid);
    }
}

/* ---------------------------------------------------------------------------------
 * Thread create / exit (PASSIVE_LEVEL; create runs in the CREATOR's context)
 * ------------------------------------------------------------------------------- */
static UINT64 TgcQueryThreadStart(HANDLE ThreadId)
{
    PETHREAD thread = NULL;
    HANDLE h = NULL;
    PVOID start = NULL;

    if (!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &thread))) return 0;
    if (NT_SUCCESS(ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, NULL, TGC_THREAD_QUERY_INFORMATION,
                                         *PsThreadType, KernelMode, &h))) {
        (VOID)ZwQueryInformationThread(h, ThreadQuerySetWin32StartAddress, &start, sizeof(start), NULL);
        ZwClose(h);
    }
    ObDereferenceObject(thread);
    return (UINT64)(ULONG_PTR)start;
}

static VOID TgcThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    UINT32 pid = HandleToULong(ProcessId);
    UINT32 tid = HandleToULong(ThreadId);
    UINT32 creator = TgcCurrentPid();
    TGC_BUILDER b;
    TGC_THREAD_EVENT* ev;
    LONG prevThreads = -1;

    if (Create) prevThreads = TgcProcIncrementThreads(pid);
    if (!TgcEnabled(TGC_EN_THREAD)) return;
    if (TgcProcGetTier(pid) == TGC_TIER_EXCLUDED && TgcProcGetTier(creator) == TGC_TIER_EXCLUDED) return;

    ev = (TGC_THREAD_EVENT*)TgcEventBegin(&b, Create ? TGC_EV_THREAD_CREATE : TGC_EV_THREAD_EXIT,
                                          sizeof(*ev), 0, pid, tid);
    if (ev == NULL) return;
    ev->CreatorProcessId = creator;
    ev->CreatorThreadId  = TgcCurrentTid();
    if (Create) {
        if (prevThreads == 0) ev->ThreadFlags |= TGC_THF_INITIAL;
        if (creator != pid && creator != 4 && prevThreads != 0) ev->ThreadFlags |= TGC_THF_REMOTE;
        ev->StartAddress = TgcQueryThreadStart(ThreadId);
    }
    TgcEventCommit(&b);
}

/* ---------------------------------------------------------------------------------
 * Image load (PASSIVE_LEVEL; ProcessId == 0 for kernel-mode images)
 * ------------------------------------------------------------------------------- */
static VOID TgcImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    UINT32 pid = HandleToULong(ProcessId);
    PCUNICODE_STRING name = FullImageName;
    TGC_BUILDER b;
    TGC_IMAGE_LOAD* ev;

    if (!TgcEnabled(TGC_EN_IMAGE)) return;
    /* keep image loads even for EXCLUDED processes: cheap and needed for baselines */

    if ((name == NULL || name->Length == 0) && ImageInfo->ExtendedInfoPresent) {
        PIMAGE_INFO_EX ex = CONTAINING_RECORD(ImageInfo, IMAGE_INFO_EX, ImageInfo);
        if (ex->FileObject) name = &ex->FileObject->FileName;
    }

    ev = (TGC_IMAGE_LOAD*)TgcEventBegin(&b, TGC_EV_IMAGE_LOAD, sizeof(*ev), name ? name->Length : 0,
                                        pid, TgcCurrentTid());
    if (ev == NULL) return;
    ev->ImageBase       = (UINT64)(ULONG_PTR)ImageInfo->ImageBase;
    ev->ImageSize       = ImageInfo->ImageSize;
    ev->SignatureLevel  = (UINT8)ImageInfo->ImageSignatureLevel;
    ev->SignatureType   = (UINT8)ImageInfo->ImageSignatureType;
    ev->SystemModeImage = (UINT8)ImageInfo->SystemModeImage;
    TgcEventPutString(&b, &ev->ImagePath, name);
    TgcEventCommit(&b);
}

/* ------------------------------------------------------------------------------- */
NTSTATUS TgcProcessCallbacksInit(VOID)
{
    NTSTATUS status;

    /* Requires the driver to be linked with /INTEGRITYCHECK, else STATUS_ACCESS_DENIED. */
    status = PsSetCreateProcessNotifyRoutineEx(TgcProcessNotify, FALSE);
    if (!NT_SUCCESS(status)) { TGC_LOG("PsSetCreateProcessNotifyRoutineEx 0x%08X", status); return status; }
    g.ProcessCbRegistered = TRUE;

    status = PsSetCreateThreadNotifyRoutine(TgcThreadNotify);
    if (!NT_SUCCESS(status)) { TGC_LOG("PsSetCreateThreadNotifyRoutine 0x%08X", status); return status; }
    g.ThreadCbRegistered = TRUE;

    status = PsSetLoadImageNotifyRoutine(TgcImageNotify);
    if (!NT_SUCCESS(status)) { TGC_LOG("PsSetLoadImageNotifyRoutine 0x%08X", status); return status; }
    g.ImageCbRegistered = TRUE;
    return STATUS_SUCCESS;
}

VOID TgcProcessCallbacksShutdown(VOID)
{
    if (g.ImageCbRegistered)   { PsRemoveLoadImageNotifyRoutine(TgcImageNotify);          g.ImageCbRegistered = FALSE; }
    if (g.ThreadCbRegistered)  { PsRemoveCreateThreadNotifyRoutine(TgcThreadNotify);      g.ThreadCbRegistered = FALSE; }
    if (g.ProcessCbRegistered) { PsSetCreateProcessNotifyRoutineEx(TgcProcessNotify, TRUE); g.ProcessCbRegistered = FALSE; }
}
