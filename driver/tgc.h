/*
 * tgc.h - TheGreatCollector kernel sensor, internal definitions.
 *
 * One WDM minifilter driver hosting every kernel sensor:
 *   - process / thread / image callbacks       (process.c)
 *   - process & thread handle callbacks         (objcb.c)
 *   - file system minifilter incl. named pipes  (fileflt.c)
 *   - registry callback                         (registry.c)
 *   - WFP callouts: ALE + TCP stream content    (network.c)
 * Records go into one bounded non-paged queue (queue.c) that the service drains
 * over a locked-down filter communication port (comm.c).
 *
 * IRQL rules every sensor follows:
 *   - Record allocation / commit is safe at <= DISPATCH_LEVEL.
 *   - Names, contexts, user buffers are touched only at PASSIVE/APC in pre-ops;
 *     post-ops (may run at DISPATCH) only use data prepared in the pre-op.
 */
#pragma once

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "../common/tgc_protocol.h"

#define TGC_TAG          'cgT0'
#define TGC_TAG_EVENT    'cgT1'
#define TGC_TAG_NAME     'cgT2'
#define TGC_TAG_PROC     'cgT3'
#define TGC_TAG_FLOW     'cgT4'
#define TGC_TAG_IOCTX    'cgT5'

#define TGC_ALTITUDE_OB  L"385101"
#define TGC_ALTITUDE_REG L"385102"

#define TGC_PROCESS_TERMINATE           0x0001
#define TGC_PROCESS_CREATE_THREAD       0x0002
#define TGC_PROCESS_VM_OPERATION        0x0008
#define TGC_PROCESS_VM_WRITE            0x0020
#define TGC_PROCESS_DUP_HANDLE          0x0040
#define TGC_PROCESS_SET_INFORMATION     0x0200
#define TGC_PROCESS_SUSPEND_RESUME      0x0800
#define TGC_THREAD_TERMINATE            0x0001
#define TGC_THREAD_SUSPEND_RESUME       0x0002
#define TGC_THREAD_SET_CONTEXT          0x0010
#define TGC_THREAD_SET_INFORMATION      0x0020
#define TGC_THREAD_QUERY_INFORMATION    0x0040

/* ------------------------------------------------------------------------------- */
typedef struct _TGC_GLOBALS {
    PDRIVER_OBJECT   DriverObject;
    PFLT_FILTER      Filter;
    PFLT_PORT        ServerPort;
    PFLT_PORT        ClientPort;
    volatile LONG    ClientPid;          /* connected service; always EXCLUDED + protected */
    volatile LONG    Unloading;
    TGC_CONFIG       Config;             /* fields read without locks (32-bit atomic) */
    UNICODE_STRING   AllowedClientImage; /* path suffix the connecting process must match */

    BOOLEAN          ProcessCbRegistered;
    BOOLEAN          ThreadCbRegistered;
    BOOLEAN          ImageCbRegistered;
    PVOID            ObRegistration;
    LARGE_INTEGER    RegCookie;
    BOOLEAN          RegRegistered;

    NPAGED_LOOKASIDE_LIST IoCtxLookaside;
    BOOLEAN          IoCtxLookasideInit;
    volatile LONG64  NextFileKey;
} TGC_GLOBALS;

extern TGC_GLOBALS g;

/* ---- queue.c --------------------------------------------------------------------
 * Builder pattern: Begin() allocates header+fixed+var capacity, Put*() append
 * variable data, Commit() enqueues (or Abort()). Begin returns NULL when the queue
 * budget is exhausted (the drop is counted).                                       */
typedef struct _TGC_BUILDER {
    PVOID   Entry;        /* internal queue entry */
    PUCHAR  Base;         /* record header */
    UINT32  Capacity;     /* bytes usable from Base */
    UINT32  Used;
} TGC_BUILDER, *PTGC_BUILDER;

NTSTATUS TgcQueueInit(VOID);
VOID     TgcQueueShutdown(VOID);
PVOID    TgcEventBegin(_Out_ PTGC_BUILDER B, UINT16 Type, UINT32 FixedSize, UINT32 VarCapacity,
                       UINT32 ProcessId, UINT32 ThreadId);
VOID     TgcEventPutBytes(_Inout_ PTGC_BUILDER B, _Out_ TGC_VAR* Var, _In_reads_bytes_opt_(Len) const VOID* Src, UINT32 Len);
VOID     TgcEventPutString(_Inout_ PTGC_BUILDER B, _Out_ TGC_VAR* Var, _In_opt_ PCUNICODE_STRING Str);
BOOLEAN  TgcEventPutUnsafeBytes(_Inout_ PTGC_BUILDER B, _Out_ TGC_VAR* Var, _In_ const VOID* Src, UINT32 Len,
                                KPROCESSOR_MODE Mode);
PVOID    TgcEventReserve(_Inout_ PTGC_BUILDER B, _Out_ TGC_VAR* Var, UINT32 Len);
VOID     TgcEventCommit(_Inout_ PTGC_BUILDER B);
VOID     TgcEventAbort(_Inout_ PTGC_BUILDER B);
NTSTATUS TgcQueueDrain(_Out_writes_bytes_(OutLen) PUCHAR UserOut, UINT32 OutLen, UINT32 WaitMs,
                       _Out_ TGC_EVENTS_REPLY* Reply);
VOID     TgcQueueWakeAll(VOID);

static __inline UINT16 TgcHeaderFlags(PTGC_BUILDER B) { return ((TGC_EVENT_HEADER*)B->Base)->Flags; }
static __inline VOID   TgcSetFlag(PTGC_BUILDER B, UINT16 F) { ((TGC_EVENT_HEADER*)B->Base)->Flags |= F; }

/* ---- proctrack.c ---------------------------------------------------------------- */
NTSTATUS TgcProcInit(VOID);
VOID     TgcProcShutdown(VOID);
VOID     TgcProcInsert(UINT32 Pid, INT64 CreateTime);
VOID     TgcProcRemove(UINT32 Pid);
UINT32   TgcProcGetTier(UINT32 Pid);                       /* <= DISPATCH_LEVEL */
BOOLEAN  TgcProcSetTier(UINT32 Pid, INT64 CreateTime, UINT32 Tier);
LONG     TgcProcIncrementThreads(UINT32 Pid);              /* returns previous count, -1 unknown */

/* ---- comm.c --------------------------------------------------------------------- */
NTSTATUS TgcCommInit(VOID);
VOID     TgcCommShutdown(VOID);

/* ---- sensors -------------------------------------------------------------------- */
NTSTATUS TgcProcessCallbacksInit(VOID);
VOID     TgcProcessCallbacksShutdown(VOID);
NTSTATUS TgcObCallbacksInit(VOID);
VOID     TgcObCallbacksShutdown(VOID);
NTSTATUS TgcRegistryInit(VOID);
VOID     TgcRegistryShutdown(VOID);
NTSTATUS TgcNetInit(_In_ PDRIVER_OBJECT DriverObject);
VOID     TgcNetShutdown(VOID);

extern CONST FLT_REGISTRATION TgcFilterRegistration;
extern const SIZE_T TgcIoContextSize;

/* ---- helpers -------------------------------------------------------------------- */
static __inline UINT32 TgcMin32(UINT64 a, UINT64 b) { return (UINT32)(a < b ? a : b); }
static __inline BOOLEAN TgcEnabled(UINT32 Bit) { return (g.Config.EnableMask & Bit) != 0; }
static __inline UINT32 TgcCurrentPid(VOID) { return HandleToULong(PsGetCurrentProcessId()); }
static __inline UINT32 TgcCurrentTid(VOID) { return HandleToULong(PsGetCurrentThreadId()); }

#define TGC_LOG(fmt, ...) DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[tgc] " fmt "\n", __VA_ARGS__)
