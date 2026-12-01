/*
 * fileflt.c - file system minifilter sensor (disk, network redirectors, named pipes,
 *             mailslots).
 *
 * Per handle (stream handle context) we keep a FileKey, the normalized name and
 * byte/op counters. Every READ / WRITE record carries the name, offset, lengths,
 * status and the first N bytes actually transferred ("what was read / written").
 * CLEANUP emits a per-handle summary so the baseline still has volumes when content
 * capture is reduced by policy.
 *
 * Content capture rules (crash-safety first):
 *   READ : data exists only after completion. Pre-op locks the buffer (MDL) so the
 *          post-op - possibly at DISPATCH in an arbitrary thread - can map it.
 *          Fast I/O is refused while capturing so the request comes back as an IRP.
 *   WRITE: data exists before the operation. Captured in the pre-op from the MDL, or
 *          from the user buffer under SEH when we are in the requestor's context at
 *          PASSIVE_LEVEL; the record is finalised with the status in the post-op.
 *   Paging I/O (memory-mapped files, cache manager flushes) is skipped unless
 *   TGC_EN_FILE_PAGING_IO is set: the cached read/write was already captured at the
 *   point the application issued it.
 */
#include "tgc.h"

typedef struct _TGC_SH_CONTEXT {
    UINT64          FileKey;
    UNICODE_STRING  Name;            /* non-paged copy */
    volatile LONG64 BytesRead;
    volatile LONG64 BytesWritten;
    volatile LONG   ReadOps;
    volatile LONG   WriteOps;
} TGC_SH_CONTEXT, *PTGC_SH_CONTEXT;

typedef struct _TGC_IO_CONTEXT {
    PTGC_SH_CONTEXT Sh;              /* referenced; released in post-op */
    TGC_BUILDER     B;               /* record built in pre-op (write / setinfo) */
    UINT32          Pid;
    UINT32          Tid;
    INT64           Offset;
    UINT32          Length;
    UINT32          CaptureLen;
    UINT16          Flags;
} TGC_IO_CONTEXT, *PTGC_IO_CONTEXT;

static const UNICODE_STRING gEmptyName = { 0, 0, NULL };

const SIZE_T TgcIoContextSize = sizeof(TGC_IO_CONTEXT);   /* lookaside entry size (main.c) */

/* ------------------------------------------------------------------------------- */

static PTGC_IO_CONTEXT TgcIoAlloc(VOID)
{
    PTGC_IO_CONTEXT io = (PTGC_IO_CONTEXT)ExAllocateFromNPagedLookasideList(&g.IoCtxLookaside);
    /* The lookaside list is created with TgcIoContextSize == sizeof(TGC_IO_CONTEXT) (main.c);
       the analyzer cannot see that across translation units. */
#pragma warning(suppress: 6386)
    if (io) RtlZeroMemory(io, sizeof(*io));
    return io;
}

static VOID TgcIoFree(PTGC_IO_CONTEXT io)
{
    TgcEventAbort(&io->B);           /* no-op when already committed */
    if (io->Sh) FltReleaseContext(io->Sh);
    ExFreeToNPagedLookasideList(&g.IoCtxLookaside, io);
}

static PTGC_SH_CONTEXT TgcGetSh(PCFLT_RELATED_OBJECTS FltObjects)
{
    PTGC_SH_CONTEXT ctx = NULL;
    if (FltObjects->FileObject == NULL) return NULL;
    if (!NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT*)&ctx))) {
        return NULL;
    }
    return ctx;
}

static __inline PCUNICODE_STRING TgcShName(PTGC_SH_CONTEXT Sh) { return Sh ? &Sh->Name : &gEmptyName; }

static BOOLEAN TgcShouldTrace(PFLT_CALLBACK_DATA Data, UINT32* Pid, UINT32* Tier)
{
    if (!TgcEnabled(TGC_EN_FILE)) return FALSE;
    *Pid = (UINT32)FltGetRequestorProcessId(Data);
    *Tier = TgcProcGetTier(*Pid);
    return *Tier != TGC_TIER_EXCLUDED;
}

static __inline UINT32 TgcRequestorTid(PFLT_CALLBACK_DATA Data)
{
    return Data->Thread ? HandleToULong(PsGetThreadId(Data->Thread)) : 0;
}

static UINT16 TgcIoFlags(PFLT_CALLBACK_DATA Data)
{
    UINT16 f = 0;
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) f |= TGC_EVF_PAGING_IO;
    if (FLT_IS_FASTIO_OPERATION(Data)) f |= TGC_EVF_FAST_IO;
    if (Data->RequestorMode == KernelMode) f |= TGC_EVF_KERNEL_REQUESTOR;
    return f;
}

/* ---------------------------------------------------------------------------------
 * IRP_MJ_CREATE / IRP_MJ_CREATE_NAMED_PIPE
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                     PVOID* CompletionContext)
{
    UINT32 pid, tier;
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;   /* post-create always runs at PASSIVE_LEVEL */
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI TgcPostCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                       PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    PFLT_FILE_NAME_INFORMATION ni = NULL;
    PCUNICODE_STRING name;
    NTSTATUS status = Data->IoStatus.Status;
    PTGC_SH_CONTEXT sh = NULL;
    UINT64 fileKey = 0;
    TGC_BUILDER b;
    TGC_FILE_CREATE* ev;
    PFLT_IO_PARAMETER_BLOCK iopb = Data->Iopb;
    UINT32 pid = (UINT32)FltGetRequestorProcessId(Data);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) || status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni))) {
        (VOID)FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    }
    /* failed opens frequently have no queryable name: fall back to the raw open name */
    name = ni ? &ni->Name : &FltObjects->FileObject->FileName;

    if (NT_SUCCESS(status)) {
        if (NT_SUCCESS(FltAllocateContext(g.Filter, FLT_STREAMHANDLE_CONTEXT, sizeof(TGC_SH_CONTEXT),
                                          NonPagedPoolNx, (PFLT_CONTEXT*)&sh))) {
            RtlZeroMemory(sh, sizeof(*sh));
            sh->FileKey = (UINT64)InterlockedIncrement64(&g.NextFileKey);
            if (name->Length) {
                /* Owned by the context: freed in TgcShCleanup when the last reference is released. */
#pragma warning(suppress: 6014)
                sh->Name.Buffer = (PWCH)ExAllocatePool2(POOL_FLAG_NON_PAGED, name->Length, TGC_TAG_NAME);
                if (sh->Name.Buffer) {
                    RtlCopyMemory(sh->Name.Buffer, name->Buffer, name->Length);
                    sh->Name.Length = sh->Name.MaximumLength = name->Length;
                }
            }
            if (NT_SUCCESS(FltSetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                                     FLT_SET_CONTEXT_KEEP_IF_EXISTS, sh, NULL))) {
                fileKey = sh->FileKey;
            }
            FltReleaseContext(sh);   /* on failure this frees it via the cleanup callback */
        }
    }

    ev = (TGC_FILE_CREATE*)TgcEventBegin(&b, TGC_EV_FILE_CREATE, sizeof(*ev), name->Length, pid, TgcRequestorTid(Data));
    if (ev) {
        ev->FileKey       = fileKey;
        ev->MajorFunction = iopb->MajorFunction;
        if (iopb->MajorFunction == IRP_MJ_CREATE) {
            ev->DesiredAccess  = iopb->Parameters.Create.SecurityContext
                               ? iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
            ev->ShareAccess    = iopb->Parameters.Create.ShareAccess;
            ev->FileAttributes = iopb->Parameters.Create.FileAttributes;
        } else {
            ev->DesiredAccess  = iopb->Parameters.CreatePipe.SecurityContext
                               ? iopb->Parameters.CreatePipe.SecurityContext->DesiredAccess : 0;
            ev->ShareAccess    = iopb->Parameters.CreatePipe.ShareAccess;
        }
        ev->CreateOptions     = iopb->Parameters.Create.Options & 0x00FFFFFF;
        ev->CreateDisposition = (iopb->Parameters.Create.Options >> 24) & 0xFF;
        ev->Status            = status;
        ev->Information       = (UINT64)Data->IoStatus.Information;
        ev->VolumeDeviceType  = FltObjects->FileObject->DeviceObject
                              ? FltObjects->FileObject->DeviceObject->DeviceType : 0;
        if (Data->RequestorMode == KernelMode) ev->H.Flags |= TGC_EVF_KERNEL_REQUESTOR;
        TgcEventPutString(&b, &ev->FileName, name);
        TgcEventCommit(&b);
    }

    if (ni) FltReleaseFileNameInformation(ni);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ---------------------------------------------------------------------------------
 * IRP_MJ_READ
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                   PVOID* CompletionContext)
{
    UINT32 pid, tier, capture = 0;
    PTGC_IO_CONTEXT io;
    UINT16 flags = 0;
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) && !TgcEnabled(TGC_EN_FILE_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (tier == TGC_TIER_FULL) {
        capture = TgcMin32(Data->Iopb->Parameters.Read.Length, g.Config.FileReadCaptureBytes);
    } else {
        flags |= TGC_EVF_TIER_METADATA;
    }

    if (capture) {
        if (FLT_IS_FASTIO_OPERATION(Data)) return FLT_PREOP_DISALLOW_FASTIO;  /* re-issued as IRP */
        if (Data->Iopb->Parameters.Read.MdlAddress == NULL && !NT_SUCCESS(FltLockUserBuffer(Data))) {
            capture = 0;
            flags |= TGC_EVF_DATA_UNAVAILABLE;
        }
    }

    io = TgcIoAlloc();
    if (io == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    io->Sh         = TgcGetSh(FltObjects);
    io->Pid        = pid;
    io->Tid        = TgcRequestorTid(Data);
    io->Offset     = Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    io->Length     = Data->Iopb->Parameters.Read.Length;
    io->CaptureLen = capture;
    io->Flags      = flags | TgcIoFlags(Data);
    *CompletionContext = io;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

/* may run at DISPATCH_LEVEL */
static FLT_POSTOP_CALLBACK_STATUS FLTAPI TgcPostRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                     PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    PTGC_IO_CONTEXT io = (PTGC_IO_CONTEXT)CompletionContext;
    NTSTATUS status = Data->IoStatus.Status;
    ULONG_PTR transferred = NT_SUCCESS(status) ? Data->IoStatus.Information : 0;
    TGC_FILE_IO* ev;
    UINT32 copy;
    PCUNICODE_STRING name = TgcShName(io->Sh);
    UNREFERENCED_PARAMETER(FltObjects);

    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        copy = TgcMin32(io->CaptureLen, transferred);
        ev = (TGC_FILE_IO*)TgcEventBegin(&io->B, TGC_EV_FILE_READ, sizeof(*ev), name->Length + copy, io->Pid, io->Tid);
        if (ev) {
            ev->H.Flags          |= io->Flags;
            ev->FileKey           = io->Sh ? io->Sh->FileKey : 0;
            ev->Offset            = io->Offset;
            ev->RequestedLength   = io->Length;
            ev->TransferredLength = (UINT32)transferred;
            ev->Status            = status;
            ev->IrpFlags          = Data->Iopb->IrpFlags;
            TgcEventPutString(&io->B, &ev->FileName, name);
            if (copy) {
                PMDL mdl = Data->Iopb->Parameters.Read.MdlAddress;
                PVOID src = mdl ? MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute) : NULL;
                if (src) {
                    TgcEventPutBytes(&io->B, &ev->Data, src, copy);
                } else {
                    ev->H.Flags |= TGC_EVF_DATA_UNAVAILABLE;
                }
            }
            if (copy < transferred && !(ev->H.Flags & TGC_EVF_TIER_METADATA)) ev->H.Flags |= TGC_EVF_DATA_TRUNCATED;
            TgcEventCommit(&io->B);
        }
        if (io->Sh) {
            InterlockedAdd64(&io->Sh->BytesRead, (LONG64)transferred);
            InterlockedIncrement(&io->Sh->ReadOps);
        }
    }
    TgcIoFree(io);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ---------------------------------------------------------------------------------
 * IRP_MJ_WRITE
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreWrite(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                    PVOID* CompletionContext)
{
    UINT32 pid, tier, capture = 0;
    PTGC_IO_CONTEXT io;
    TGC_FILE_IO* ev;
    PCUNICODE_STRING name;
    PFLT_IO_PARAMETER_BLOCK iopb = Data->Iopb;
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (FlagOn(iopb->IrpFlags, IRP_PAGING_IO) && !TgcEnabled(TGC_EN_FILE_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (tier == TGC_TIER_FULL) capture = TgcMin32(iopb->Parameters.Write.Length, g.Config.FileWriteCaptureBytes);

    io = TgcIoAlloc();
    if (io == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    io->Sh  = TgcGetSh(FltObjects);
    io->Pid = pid;
    io->Tid = TgcRequestorTid(Data);
    name = TgcShName(io->Sh);

    ev = (TGC_FILE_IO*)TgcEventBegin(&io->B, TGC_EV_FILE_WRITE, sizeof(*ev), name->Length + capture, pid, io->Tid);
    if (ev) {
        ev->H.Flags        |= TgcIoFlags(Data) | (tier == TGC_TIER_FULL ? 0 : TGC_EVF_TIER_METADATA);
        ev->FileKey         = io->Sh ? io->Sh->FileKey : 0;
        ev->Offset          = iopb->Parameters.Write.ByteOffset.QuadPart;
        ev->RequestedLength = iopb->Parameters.Write.Length;
        ev->IrpFlags        = iopb->IrpFlags;
        TgcEventPutString(&io->B, &ev->FileName, name);

        if (capture) {
            PMDL mdl = iopb->Parameters.Write.MdlAddress;
            PVOID buf = iopb->Parameters.Write.WriteBuffer;
            if (mdl) {
                PVOID src = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
                if (src) TgcEventPutBytes(&io->B, &ev->Data, src, capture);
                else     TgcSetFlag(&io->B, TGC_EVF_DATA_UNAVAILABLE);
            } else if (buf && KeGetCurrentIrql() == PASSIVE_LEVEL &&
                       (Data->Thread == NULL || IoThreadToProcess(Data->Thread) == PsGetCurrentProcess())) {
                (VOID)TgcEventPutUnsafeBytes(&io->B, &ev->Data, buf, capture, Data->RequestorMode);
            } else {
                TgcSetFlag(&io->B, TGC_EVF_DATA_UNAVAILABLE);
            }
            if (capture < iopb->Parameters.Write.Length) TgcSetFlag(&io->B, TGC_EVF_DATA_TRUNCATED);
        }
    }
    *CompletionContext = io;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI TgcPostWrite(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                      PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    PTGC_IO_CONTEXT io = (PTGC_IO_CONTEXT)CompletionContext;
    NTSTATUS status = Data->IoStatus.Status;
    ULONG_PTR transferred = NT_SUCCESS(status) ? Data->IoStatus.Information : 0;
    UNREFERENCED_PARAMETER(FltObjects);

    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        if (io->B.Base) {
            TGC_FILE_IO* ev = (TGC_FILE_IO*)io->B.Base;
            ev->Status = status;
            ev->TransferredLength = (UINT32)transferred;
            TgcEventCommit(&io->B);
        }
        if (io->Sh) {
            InterlockedAdd64(&io->Sh->BytesWritten, (LONG64)transferred);
            InterlockedIncrement(&io->Sh->WriteOps);
        }
    }
    TgcIoFree(io);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ---------------------------------------------------------------------------------
 * IRP_MJ_SET_INFORMATION - rename, hard link, delete, truncate, timestamps (timestomp)
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                      PVOID* CompletionContext)
{
    UINT32 pid, tier, raw;
    PTGC_IO_CONTEXT io;
    TGC_FILE_SETINFO* ev;
    PFLT_FILE_NAME_INFORMATION dest = NULL;
    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    PVOID info = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    ULONG infoLen = Data->Iopb->Parameters.SetFileInformation.Length;
    PCUNICODE_STRING name;
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (cls == FilePositionInformation) return FLT_PREOP_SUCCESS_NO_CALLBACK;  /* pure noise */

    if ((cls == FileRenameInformation || cls == FileRenameInformationEx ||
         cls == FileLinkInformation   || cls == FileLinkInformationEx) &&
        info != NULL && infoLen >= sizeof(FILE_RENAME_INFORMATION) && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        PFILE_RENAME_INFORMATION ri = (PFILE_RENAME_INFORMATION)info;   /* LINK layout is identical */
        (VOID)FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                                   ri->RootDirectory, ri->FileName, ri->FileNameLength,
                                                   FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &dest);
    }

    io = TgcIoAlloc();
    if (io == NULL) { if (dest) FltReleaseFileNameInformation(dest); return FLT_PREOP_SUCCESS_NO_CALLBACK; }
    io->Sh = TgcGetSh(FltObjects);
    name = TgcShName(io->Sh);
    raw = info ? TgcMin32(infoLen, g.Config.SetInfoCaptureBytes) : 0;

    ev = (TGC_FILE_SETINFO*)TgcEventBegin(&io->B, TGC_EV_FILE_SETINFO, sizeof(*ev),
                                          name->Length + (dest ? dest->Name.Length : 0) + raw,
                                          pid, TgcRequestorTid(Data));
    if (ev) {
        ev->H.Flags  |= TgcIoFlags(Data);
        ev->FileKey   = io->Sh ? io->Sh->FileKey : 0;
        ev->InfoClass = (UINT32)cls;
        TgcEventPutString(&io->B, &ev->FileName, name);
        if (dest) TgcEventPutString(&io->B, &ev->TargetName, &dest->Name);
        /* SetInformation buffers are system buffers (I/O manager captured). */
        if (raw) TgcEventPutBytes(&io->B, &ev->RawInfo, info, raw);
    }
    if (dest) FltReleaseFileNameInformation(dest);
    *CompletionContext = io;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI TgcPostSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                        PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    PTGC_IO_CONTEXT io = (PTGC_IO_CONTEXT)CompletionContext;
    UNREFERENCED_PARAMETER(FltObjects);
    if (!FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) && io->B.Base) {
        ((TGC_FILE_SETINFO*)io->B.Base)->Status = Data->IoStatus.Status;
        TgcEventCommit(&io->B);
    }
    TgcIoFree(io);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* ---------------------------------------------------------------------------------
 * IRP_MJ_CLEANUP - handle closed: per-handle totals
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreCleanup(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                      PVOID* CompletionContext)
{
    UINT32 pid, tier;
    PTGC_SH_CONTEXT sh;
    TGC_BUILDER b;
    TGC_FILE_CLEANUP* ev;
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    sh = TgcGetSh(FltObjects);
    if (sh == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ev = (TGC_FILE_CLEANUP*)TgcEventBegin(&b, TGC_EV_FILE_CLEANUP, sizeof(*ev), sh->Name.Length, pid, TgcRequestorTid(Data));
    if (ev) {
        ev->FileKey         = sh->FileKey;
        ev->BytesRead       = (UINT64)sh->BytesRead;
        ev->BytesWritten    = (UINT64)sh->BytesWritten;
        ev->ReadOps         = (UINT32)sh->ReadOps;
        ev->WriteOps        = (UINT32)sh->WriteOps;
        ev->FileObjectFlags = FltObjects->FileObject->Flags;
        ev->DeletePending   = FltObjects->FileObject->DeletePending;
        TgcEventPutString(&b, &ev->FileName, &sh->Name);
        TgcEventCommit(&b);
    }
    FltReleaseContext(sh);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------------------------------------------------------------------------------
 * Section creation (file mapped as data or image; PAGE_EXECUTE* => code)
 * ------------------------------------------------------------------------------- */
static FLT_PREOP_CALLBACK_STATUS FLTAPI TgcPreAcquireSection(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
                                                             PVOID* CompletionContext)
{
    UINT32 pid, tier;
    PTGC_SH_CONTEXT sh;
    TGC_BUILDER b;
    TGC_FILE_SECTION* ev;
    PCUNICODE_STRING name;
    *CompletionContext = NULL;

    if (!TgcShouldTrace(Data, &pid, &tier)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    sh = TgcGetSh(FltObjects);
    name = TgcShName(sh);

    ev = (TGC_FILE_SECTION*)TgcEventBegin(&b, TGC_EV_FILE_SECTION, sizeof(*ev), name->Length, pid, TgcRequestorTid(Data));
    if (ev) {
        ev->FileKey        = sh ? sh->FileKey : 0;
        ev->SyncType       = (UINT32)Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType;
        ev->PageProtection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
        TgcEventPutString(&b, &ev->FileName, name);
        TgcEventCommit(&b);
    }
    if (sh) FltReleaseContext(sh);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* ---------------------------------------------------------------------------------
 * Registration
 * ------------------------------------------------------------------------------- */
static VOID FLTAPI TgcShCleanup(PFLT_CONTEXT Context, FLT_CONTEXT_TYPE ContextType)
{
    PTGC_SH_CONTEXT sh = (PTGC_SH_CONTEXT)Context;
    UNREFERENCED_PARAMETER(ContextType);
    if (sh->Name.Buffer) ExFreePoolWithTag(sh->Name.Buffer, TGC_TAG_NAME);
}

static NTSTATUS FLTAPI TgcInstanceSetup(PCFLT_RELATED_OBJECTS FltObjects, FLT_INSTANCE_SETUP_FLAGS Flags,
                                        DEVICE_TYPE VolumeDeviceType, FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    /* Attach everywhere: local disks, removable, network redirectors (SMB/WebDAV),
       NPFS and MSFS (named pipes are a primary lateral-movement / C2 channel). */
    if (VolumeFilesystemType == FLT_FSTYPE_RAW) return STATUS_FLT_DO_NOT_ATTACH;
    return STATUS_SUCCESS;
}

static NTSTATUS FLTAPI TgcInstanceQueryTeardown(PCFLT_RELATED_OBJECTS FltObjects, FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

NTSTATUS FLTAPI TgcFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);   /* main.c */

static const FLT_CONTEXT_REGISTRATION gContexts[] = {
    { FLT_STREAMHANDLE_CONTEXT, 0, TgcShCleanup, sizeof(TGC_SH_CONTEXT), 'cHgT', NULL, NULL, NULL },
    { FLT_CONTEXT_END }
};

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE,             0, TgcPreCreate,  TgcPostCreate,  NULL },
    { IRP_MJ_CREATE_NAMED_PIPE,  0, TgcPreCreate,  TgcPostCreate,  NULL },
    { IRP_MJ_READ,               0, TgcPreRead,    TgcPostRead,    NULL },
    { IRP_MJ_WRITE,              0, TgcPreWrite,   TgcPostWrite,   NULL },
    { IRP_MJ_SET_INFORMATION,    0, TgcPreSetInfo, TgcPostSetInfo, NULL },
    { IRP_MJ_CLEANUP,            0, TgcPreCleanup, NULL,           NULL },
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, TgcPreAcquireSection, NULL, NULL },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION TgcFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    FLTFL_REGISTRATION_SUPPORT_NPFS_MSFS,     /* named pipes + mailslots (Win10 1607+) */
    gContexts,
    gCallbacks,
    TgcFilterUnload,
    TgcInstanceSetup,
    TgcInstanceQueryTeardown
    /* remaining callbacks zero-initialised */
};
