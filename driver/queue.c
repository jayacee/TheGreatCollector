/*
 * queue.c - bounded non-paged record queue + record builder.
 *
 * Design: a single spin-lock protected FIFO with a byte budget (Config.MaxQueueBytes).
 * When the budget is exhausted new records are dropped and counted (never block an
 * I/O path waiting for the consumer). Drops are visible to the SIEM through the
 * per-producer Sequence gaps and the counters in every TGC_EVENTS_REPLY.
 *
 * Scale-out note: at very high event rates replace the single lock with per-CPU
 * SLISTs (InterlockedPushEntrySList) merged by the drain routine.
 */
#include "tgc.h"

typedef struct _TGC_QENTRY {
    LIST_ENTRY Link;
    UINT32     AllocSize;
    UINT32     Reserved;
    /* record follows, 8-byte aligned */
} TGC_QENTRY, *PTGC_QENTRY;
C_ASSERT((sizeof(TGC_QENTRY) % 8) == 0);

typedef struct _TGC_QUEUE {
    KSPIN_LOCK      Lock;
    LIST_ENTRY      Head;
    KEVENT          Ready;
    volatile LONG64 Bytes;          /* reserved (incl. records being built) */
    volatile LONG64 Sequence;
    volatile LONG64 Queued;
    volatile LONG64 Dropped;
    volatile LONG64 BytesDropped;
    BOOLEAN         Initialized;
} TGC_QUEUE;

static TGC_QUEUE q;

NTSTATUS TgcQueueInit(VOID)
{
    KeInitializeSpinLock(&q.Lock);
    InitializeListHead(&q.Head);
    KeInitializeEvent(&q.Ready, SynchronizationEvent, FALSE);
    q.Initialized = TRUE;
    return STATUS_SUCCESS;
}

VOID TgcQueueShutdown(VOID)
{
    KIRQL irql;
    LIST_ENTRY local;

    if (!q.Initialized) return;
    InitializeListHead(&local);

    KeAcquireSpinLock(&q.Lock, &irql);
    while (!IsListEmpty(&q.Head)) {
        InsertTailList(&local, RemoveHeadList(&q.Head));
    }
    KeReleaseSpinLock(&q.Lock, irql);

    while (!IsListEmpty(&local)) {
        PTGC_QENTRY e = CONTAINING_RECORD(RemoveHeadList(&local), TGC_QENTRY, Link);
        ExFreePoolWithTag(e, TGC_TAG_EVENT);
    }
    q.Initialized = FALSE;
}

VOID TgcQueueWakeAll(VOID)
{
    KeSetEvent(&q.Ready, IO_NO_INCREMENT, FALSE);
}

/* -------------------------------------------------------------------------------- */

_Use_decl_annotations_
PVOID TgcEventBegin(PTGC_BUILDER B, UINT16 Type, UINT32 FixedSize, UINT32 VarCapacity,
                    UINT32 ProcessId, UINT32 ThreadId)
{
    UINT64 want;
    UINT32 recSize, allocSize;
    PTGC_QENTRY e;
    TGC_EVENT_HEADER* h;
    LONG64 after;

    RtlZeroMemory(B, sizeof(*B));

    want = (UINT64)FixedSize + VarCapacity;
    if (want > TGC_MAX_EVENT_SIZE) {
        /* Caller asked for more than a record may hold: shrink the variable area;
           Put*() will mark truncation. */
        want = TGC_MAX_EVENT_SIZE;
    }
    recSize   = TGC_ALIGN8((UINT32)want);
    allocSize = sizeof(TGC_QENTRY) + recSize;

    after = InterlockedAdd64(&q.Bytes, allocSize);
    if ((UINT64)after > g.Config.MaxQueueBytes || g.Unloading) {
        InterlockedAdd64(&q.Bytes, -(LONG64)allocSize);
        InterlockedIncrement64(&q.Dropped);
        InterlockedAdd64(&q.BytesDropped, allocSize);
        /* Consume a sequence number so the gap is visible downstream. */
        InterlockedIncrement64(&q.Sequence);
        return NULL;
    }

    e = (PTGC_QENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, TGC_TAG_EVENT);
    if (e == NULL) {
        InterlockedAdd64(&q.Bytes, -(LONG64)allocSize);
        InterlockedIncrement64(&q.Dropped);
        InterlockedIncrement64(&q.Sequence);
        return NULL;
    }
    /* ExAllocatePool2 zeroes the allocation. */
    e->AllocSize = allocSize;

    B->Entry    = e;
    B->Base     = (PUCHAR)(e + 1);
    B->Capacity = recSize;
    B->Used     = FixedSize;

    h = (TGC_EVENT_HEADER*)B->Base;
    h->Type      = Type;
    h->ProcessId = ProcessId;
    h->ThreadId  = ThreadId;
    {
        LARGE_INTEGER now;
        KeQuerySystemTimePrecise(&now);
        h->Timestamp = now.QuadPart;
    }
    return B->Base;
}

_Use_decl_annotations_
PVOID TgcEventReserve(PTGC_BUILDER B, TGC_VAR* Var, UINT32 Len)
{
    UINT32 room;
    PVOID p;

    Var->Offset = 0;
    Var->Length = 0;
    if (B->Base == NULL || Len == 0) return NULL;

    room = B->Capacity - B->Used;
    if (Len > room) {
        Len = room;
        TgcSetFlag(B, TGC_EVF_DATA_TRUNCATED);
        if (Len == 0) return NULL;
    }
    p = B->Base + B->Used;
    Var->Offset = B->Used;
    Var->Length = Len;
    B->Used += Len;
    return p;
}

_Use_decl_annotations_
VOID TgcEventPutBytes(PTGC_BUILDER B, TGC_VAR* Var, const VOID* Src, UINT32 Len)
{
    PVOID dst;
    if (Src == NULL) { Var->Offset = 0; Var->Length = 0; return; }
    dst = TgcEventReserve(B, Var, Len);
    if (dst) RtlCopyMemory(dst, Src, Var->Length);
}

_Use_decl_annotations_
VOID TgcEventPutString(PTGC_BUILDER B, TGC_VAR* Var, PCUNICODE_STRING Str)
{
    if (Str == NULL || Str->Buffer == NULL || Str->Length == 0) {
        Var->Offset = 0; Var->Length = 0;
        return;
    }
    TgcEventPutBytes(B, Var, Str->Buffer, Str->Length);
    if (Var->Length < Str->Length) {
        /* keep whole UTF-16 code units */
        Var->Length &= ~1u;
        TgcSetFlag(B, TGC_EVF_STRING_TRUNCATED);
    }
}

/*
 * Copy from a buffer that may be a user-mode address (or otherwise faultable).
 * Must be called at PASSIVE/APC level in the context of the owning process.
 */
_Use_decl_annotations_
BOOLEAN TgcEventPutUnsafeBytes(PTGC_BUILDER B, TGC_VAR* Var, const VOID* Src, UINT32 Len, KPROCESSOR_MODE Mode)
{
    PVOID dst = TgcEventReserve(B, Var, Len);
    if (dst == NULL) return FALSE;

    __try {
        if (Mode == UserMode) {
            ProbeForRead((PVOID)Src, Var->Length, 1);
        }
        RtlCopyMemory(dst, Src, Var->Length);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* give the space back */
        B->Used = Var->Offset;
        Var->Offset = 0;
        Var->Length = 0;
        TgcSetFlag(B, TGC_EVF_DATA_UNAVAILABLE);
        return FALSE;
    }
    return TRUE;
}

_Use_decl_annotations_
VOID TgcEventCommit(PTGC_BUILDER B)
{
    PTGC_QENTRY e = (PTGC_QENTRY)B->Entry;
    TGC_EVENT_HEADER* h;
    KIRQL irql;

    if (e == NULL) return;
    h = (TGC_EVENT_HEADER*)B->Base;
    h->Size = TGC_ALIGN8(B->Used);
    NT_ASSERT(h->Size <= B->Capacity);

    KeAcquireSpinLock(&q.Lock, &irql);
    /* Sequence assigned under the lock so it is monotonic in queue order. */
    h->Sequence = (UINT64)InterlockedIncrement64(&q.Sequence);
    InsertTailList(&q.Head, &e->Link);
    KeReleaseSpinLock(&q.Lock, irql);

    InterlockedIncrement64(&q.Queued);
    KeSetEvent(&q.Ready, IO_NO_INCREMENT, FALSE);
    B->Entry = NULL;
    B->Base = NULL;
}

_Use_decl_annotations_
VOID TgcEventAbort(PTGC_BUILDER B)
{
    PTGC_QENTRY e = (PTGC_QENTRY)B->Entry;
    if (e == NULL) return;
    InterlockedAdd64(&q.Bytes, -(LONG64)e->AllocSize);
    ExFreePoolWithTag(e, TGC_TAG_EVENT);
    B->Entry = NULL;
    B->Base = NULL;
}

/*
 * Called from the comm-port message handler at PASSIVE_LEVEL in the service's
 * context. UserOut is a user-mode buffer already probed for write by the caller.
 */
_Use_decl_annotations_
NTSTATUS TgcQueueDrain(PUCHAR UserOut, UINT32 OutLen, UINT32 WaitMs, TGC_EVENTS_REPLY* Reply)
{
    LIST_ENTRY local;
    KIRQL irql;
    UINT32 total = 0, count = 0;
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN empty;

    RtlZeroMemory(Reply, sizeof(*Reply));
    InitializeListHead(&local);

    KeAcquireSpinLock(&q.Lock, &irql);
    empty = IsListEmpty(&q.Head);
    KeReleaseSpinLock(&q.Lock, irql);

    if (empty && WaitMs != 0 && !g.Unloading) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -10000LL * (LONGLONG)(WaitMs > 1000 ? 1000 : WaitMs);
        (VOID)KeWaitForSingleObject(&q.Ready, Executive, KernelMode, FALSE, &timeout);
    }

    KeAcquireSpinLock(&q.Lock, &irql);
    while (!IsListEmpty(&q.Head)) {
        PTGC_QENTRY e = CONTAINING_RECORD(q.Head.Flink, TGC_QENTRY, Link);
        UINT32 size = ((TGC_EVENT_HEADER*)(e + 1))->Size;
        if (total + size > OutLen) break;
        RemoveEntryList(&e->Link);
        InsertTailList(&local, &e->Link);
        total += size;
        count++;
    }
    empty = IsListEmpty(&q.Head);
    KeReleaseSpinLock(&q.Lock, irql);

    if (!empty) {
        /* more pending: make sure the next waiter does not sleep */
        KeSetEvent(&q.Ready, IO_NO_INCREMENT, FALSE);
    }

    total = 0;
    while (!IsListEmpty(&local)) {
        PTGC_QENTRY e = CONTAINING_RECORD(RemoveHeadList(&local), TGC_QENTRY, Link);
        TGC_EVENT_HEADER* h = (TGC_EVENT_HEADER*)(e + 1);
        if (NT_SUCCESS(status)) {
            __try {
                RtlCopyMemory(UserOut + total, h, h->Size);
                total += h->Size;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
            }
        }
        if (!NT_SUCCESS(status)) {
            InterlockedIncrement64(&q.Dropped);
            InterlockedAdd64(&q.BytesDropped, e->AllocSize);
            count--;
        }
        InterlockedAdd64(&q.Bytes, -(LONG64)e->AllocSize);
        ExFreePoolWithTag(e, TGC_TAG_EVENT);
    }

    Reply->BytesReturned      = total;
    Reply->EventCount         = count;
    Reply->EventsQueuedTotal  = (UINT64)q.Queued;
    Reply->EventsDroppedTotal = (UINT64)q.Dropped;
    Reply->BytesDroppedTotal  = (UINT64)q.BytesDropped;
    Reply->QueueBytesNow      = (UINT64)q.Bytes;
    return status;
}
