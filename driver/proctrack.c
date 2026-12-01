/*
 * proctrack.c - per-process policy table (tier), usable at DISPATCH_LEVEL.
 *
 * The service classifies each process (signature, LOLBin list, ...) and pushes a
 * tier with TGC_CMD_SET_PROCESS_POLICY. Until then Config.DefaultTier applies, so
 * nothing is lost while the service is still thinking. (Pid, CreateTime) guards
 * against PID reuse races.
 */
#include "tgc.h"

#define TGC_PROC_BUCKETS 1024

typedef struct _TGC_PROC {
    LIST_ENTRY    Link;
    UINT32        Pid;
    UINT32        Tier;
    INT64         CreateTime;
    volatile LONG ThreadCount;
} TGC_PROC, *PTGC_PROC;

static EX_SPIN_LOCK gProcLock;
static LIST_ENTRY   gBuckets[TGC_PROC_BUCKETS];
static BOOLEAN      gProcInit;

static __inline LIST_ENTRY* Bucket(UINT32 Pid) { return &gBuckets[(Pid >> 2) % TGC_PROC_BUCKETS]; }

static PTGC_PROC FindLocked(UINT32 Pid)
{
    LIST_ENTRY* head = Bucket(Pid);
    LIST_ENTRY* le;
    for (le = head->Flink; le != head; le = le->Flink) {
        PTGC_PROC p = CONTAINING_RECORD(le, TGC_PROC, Link);
        if (p->Pid == Pid) return p;
    }
    return NULL;
}

NTSTATUS TgcProcInit(VOID)
{
    ULONG i;
    gProcLock = 0;
    for (i = 0; i < TGC_PROC_BUCKETS; i++) InitializeListHead(&gBuckets[i]);
    gProcInit = TRUE;
    return STATUS_SUCCESS;
}

VOID TgcProcShutdown(VOID)
{
    ULONG i;
    KIRQL irql;
    if (!gProcInit) return;
    irql = ExAcquireSpinLockExclusive(&gProcLock);
    for (i = 0; i < TGC_PROC_BUCKETS; i++) {
        while (!IsListEmpty(&gBuckets[i])) {
            PTGC_PROC p = CONTAINING_RECORD(RemoveHeadList(&gBuckets[i]), TGC_PROC, Link);
            ExFreePoolWithTag(p, TGC_TAG_PROC);
        }
    }
    ExReleaseSpinLockExclusive(&gProcLock, irql);
    gProcInit = FALSE;
}

VOID TgcProcInsert(UINT32 Pid, INT64 CreateTime)
{
    KIRQL irql;
    PTGC_PROC p = (PTGC_PROC)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TGC_PROC), TGC_TAG_PROC);
    PTGC_PROC old;
    if (p == NULL) return;
    p->Pid = Pid;
    p->CreateTime = CreateTime;
    p->Tier = g.Config.DefaultTier;
    p->ThreadCount = 0;

    irql = ExAcquireSpinLockExclusive(&gProcLock);
    old = FindLocked(Pid);              /* stale entry from a missed exit */
    if (old) RemoveEntryList(&old->Link);
    InsertHeadList(Bucket(Pid), &p->Link);
    ExReleaseSpinLockExclusive(&gProcLock, irql);

    if (old) ExFreePoolWithTag(old, TGC_TAG_PROC);
}

VOID TgcProcRemove(UINT32 Pid)
{
    KIRQL irql;
    PTGC_PROC p;
    irql = ExAcquireSpinLockExclusive(&gProcLock);
    p = FindLocked(Pid);
    if (p) RemoveEntryList(&p->Link);
    ExReleaseSpinLockExclusive(&gProcLock, irql);
    if (p) ExFreePoolWithTag(p, TGC_TAG_PROC);
}

UINT32 TgcProcGetTier(UINT32 Pid)
{
    KIRQL irql;
    PTGC_PROC p;
    UINT32 tier = g.Config.DefaultTier;

    if (Pid != 0 && (LONG)Pid == g.ClientPid) return TGC_TIER_EXCLUDED;  /* never trace ourselves */

    irql = ExAcquireSpinLockShared(&gProcLock);
    p = FindLocked(Pid);
    if (p) tier = p->Tier;
    ExReleaseSpinLockShared(&gProcLock, irql);
    return tier;
}

BOOLEAN TgcProcSetTier(UINT32 Pid, INT64 CreateTime, UINT32 Tier)
{
    KIRQL irql;
    PTGC_PROC p;
    PTGC_PROC fresh;
    BOOLEAN ok = FALSE;
    if (Tier > TGC_TIER_EXCLUDED) return FALSE;

    /* Processes that started before the driver loaded are not in the table yet. */
    fresh = (PTGC_PROC)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TGC_PROC), TGC_TAG_PROC);

    irql = ExAcquireSpinLockExclusive(&gProcLock);
    p = FindLocked(Pid);
    if (p && (CreateTime == 0 || p->CreateTime == CreateTime)) {
        p->Tier = Tier;
        ok = TRUE;
    } else if (p == NULL && fresh != NULL) {
        fresh->Pid = Pid;
        fresh->CreateTime = CreateTime;
        fresh->Tier = Tier;
        fresh->ThreadCount = 1;          /* already running: never flag "initial thread" */
        InsertHeadList(Bucket(Pid), &fresh->Link);
        fresh = NULL;
        ok = TRUE;
    }
    ExReleaseSpinLockExclusive(&gProcLock, irql);

    if (fresh) ExFreePoolWithTag(fresh, TGC_TAG_PROC);
    return ok;
}

LONG TgcProcIncrementThreads(UINT32 Pid)
{
    KIRQL irql;
    PTGC_PROC p;
    LONG prev = -1;
    irql = ExAcquireSpinLockShared(&gProcLock);
    p = FindLocked(Pid);
    if (p) prev = InterlockedIncrement(&p->ThreadCount) - 1;
    ExReleaseSpinLockShared(&gProcLock, irql);
    return prev;
}
