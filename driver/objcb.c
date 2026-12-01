/*
 * objcb.c - process/thread handle callbacks (ObRegisterCallbacks).
 *
 * Records every cross-process handle creation/duplication with the requested
 * access mask. This is the kernel-side proxy for "suspicious Win32 API" usage:
 *   OpenProcess(PROCESS_VM_WRITE|PROCESS_VM_OPERATION|PROCESS_CREATE_THREAD) => injection prep
 *   OpenProcess(PROCESS_VM_READ) on lsass.exe                               => credential dumping
 *   OpenThread(THREAD_SET_CONTEXT|THREAD_SUSPEND_RESUME)                    => thread hijacking
 * Also implements self-protection of the collector service process.
 *
 * Requires /INTEGRITYCHECK. Runs at PASSIVE or APC_LEVEL.
 */
#include "tgc.h"

#define TGC_PROC_PROTECT_MASK (TGC_PROCESS_TERMINATE | TGC_PROCESS_CREATE_THREAD | TGC_PROCESS_VM_OPERATION | \
                               TGC_PROCESS_VM_WRITE | TGC_PROCESS_SUSPEND_RESUME | TGC_PROCESS_SET_INFORMATION | \
                               TGC_PROCESS_DUP_HANDLE)
#define TGC_THREAD_PROTECT_MASK (TGC_THREAD_TERMINATE | TGC_THREAD_SUSPEND_RESUME | TGC_THREAD_SET_CONTEXT | \
                                 TGC_THREAD_SET_INFORMATION)

static OB_PREOP_CALLBACK_STATUS TgcObPre(PVOID RegistrationContext, POB_PRE_OPERATION_INFORMATION Info)
{
    UINT32 requestor = TgcCurrentPid();
    UINT32 targetPid, targetTid = 0;
    BOOLEAN isProcess = (Info->ObjectType == *PsProcessType);
    PACCESS_MASK desired;
    ACCESS_MASK original;
    TGC_BUILDER b;
    TGC_HANDLE_OP* ev;
    UINT32 dupSrc = 0, dupDst = 0;
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (Info->KernelHandle) return OB_PREOP_SUCCESS;

    if (isProcess) {
        targetPid = HandleToULong(PsGetProcessId((PEPROCESS)Info->Object));
    } else {
        targetTid = HandleToULong(PsGetThreadId((PETHREAD)Info->Object));
        targetPid = HandleToULong(PsGetThreadProcessId((PETHREAD)Info->Object));
    }

    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        desired  = &Info->Parameters->CreateHandleInformation.DesiredAccess;
        original = Info->Parameters->CreateHandleInformation.OriginalDesiredAccess;
    } else {
        desired  = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
        original = Info->Parameters->DuplicateHandleInformation.OriginalDesiredAccess;
        dupSrc = HandleToULong(PsGetProcessId((PEPROCESS)Info->Parameters->DuplicateHandleInformation.SourceProcess));
        dupDst = HandleToULong(PsGetProcessId((PEPROCESS)Info->Parameters->DuplicateHandleInformation.TargetProcess));
    }

    /* ---- self protection ---- */
    if (TgcEnabled(TGC_EN_SELF_PROTECT) && g.ClientPid != 0 && (LONG)targetPid == g.ClientPid &&
        (LONG)requestor != g.ClientPid && requestor != 4) {
        *desired &= ~(isProcess ? TGC_PROC_PROTECT_MASK : TGC_THREAD_PROTECT_MASK);
    }

    if (!TgcEnabled(TGC_EN_HANDLE)) return OB_PREOP_SUCCESS;
    if (requestor == targetPid && !TgcEnabled(TGC_EN_SAME_PROC_HANDLES)) return OB_PREOP_SUCCESS;
    if (TgcProcGetTier(requestor) == TGC_TIER_EXCLUDED) return OB_PREOP_SUCCESS;

    ev = (TGC_HANDLE_OP*)TgcEventBegin(&b, TGC_EV_HANDLE_OP, sizeof(*ev), 0, requestor, TgcCurrentTid());
    if (ev == NULL) return OB_PREOP_SUCCESS;
    ev->TargetProcessId       = targetPid;
    ev->TargetThreadId        = targetTid;
    ev->ObjectKind            = isProcess ? TGC_OBJ_PROCESS : TGC_OBJ_THREAD;
    ev->Operation             = (Info->Operation == OB_OPERATION_HANDLE_CREATE) ? TGC_HOP_CREATE : TGC_HOP_DUP;
    ev->OriginalDesiredAccess = original;
    ev->DesiredAccess         = *desired;
    ev->DupSourceProcessId    = dupSrc;
    ev->DupTargetProcessId    = dupDst;
    TgcEventCommit(&b);
    return OB_PREOP_SUCCESS;
}

NTSTATUS TgcObCallbacksInit(VOID)
{
    OB_OPERATION_REGISTRATION ops[2];
    OB_CALLBACK_REGISTRATION reg;
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(TGC_ALTITUDE_OB);

    RtlZeroMemory(ops, sizeof(ops));
    ops[0].ObjectType   = PsProcessType;
    ops[0].Operations   = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation = TgcObPre;
    ops[1].ObjectType   = PsThreadType;
    ops[1].Operations   = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[1].PreOperation = TgcObPre;

    RtlZeroMemory(&reg, sizeof(reg));
    reg.Version                    = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 2;
    reg.Altitude                   = altitude;
    reg.RegistrationContext        = NULL;
    reg.OperationRegistration      = ops;

    return ObRegisterCallbacks(&reg, &g.ObRegistration);
}

VOID TgcObCallbacksShutdown(VOID)
{
    if (g.ObRegistration) {
        ObUnRegisterCallbacks(g.ObRegistration);
        g.ObRegistration = NULL;
    }
}
