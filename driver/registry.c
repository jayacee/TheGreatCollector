/*
 * registry.c - registry sensor (CmRegisterCallbackEx).
 *
 * Mutations are recorded in PRE callbacks (intent + data, H.Flags has
 * TGC_EVF_PRE_OPERATION); create/open/query are recorded in POST callbacks where
 * the key object and result are known. Captures value data for SetValue and
 * (with TGC_EN_REGISTRY_READS) QueryValue - persistence (Run keys, services, COM
 * hijacks, IFEO), credential access (SAM/SECURITY hive save), defence evasion
 * (disabling Defender / ETW / AMSI via policy keys) all show up here.
 *
 * Registry callbacks run at PASSIVE_LEVEL in the caller's context. Pointers in the
 * operation structures may be user-mode; they are copied under SEH.
 */
#include "tgc.h"

static VOID TgcEmitReg(REG_NOTIFY_CLASS Cls, PVOID KeyObject, PCUNICODE_STRING ValueName,
                       UINT32 ValueType, const VOID* Data, UINT32 DataLen, NTSTATUS Status, BOOLEAN PreOp,
                       UINT32 Tier)
{
    PCUNICODE_STRING keyName = NULL;
    UNICODE_STRING valueCopy = { 0 };
    TGC_BUILDER b;
    TGC_REGISTRY_EVENT* ev;
    UINT32 capture = 0;
    KPROCESSOR_MODE mode = ExGetPreviousMode();

    if (KeyObject) {
        if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g.RegCookie, KeyObject, NULL, &keyName, 0))) keyName = NULL;
    }
    /* The UNICODE_STRING header for ValueName may itself live in user memory. */
    if (ValueName) {
        __try {
            if (mode == UserMode) ProbeForRead((PVOID)ValueName, sizeof(UNICODE_STRING), 1);
            valueCopy = *ValueName;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            RtlZeroMemory(&valueCopy, sizeof(valueCopy));
        }
    }
    if (Data && DataLen && Tier == TGC_TIER_FULL) capture = TgcMin32(DataLen, g.Config.RegistryCaptureBytes);

    ev = (TGC_REGISTRY_EVENT*)TgcEventBegin(&b, TGC_EV_REGISTRY, sizeof(*ev),
                                            (keyName ? keyName->Length : 0) + valueCopy.Length + capture,
                                            TgcCurrentPid(), TgcCurrentTid());
    if (ev) {
        ev->NotifyClass = (UINT32)Cls;
        ev->Status      = Status;
        ev->ValueType   = ValueType;
        ev->DataLength  = DataLen;
        if (PreOp) ev->H.Flags |= TGC_EVF_PRE_OPERATION;
        if (Tier != TGC_TIER_FULL) ev->H.Flags |= TGC_EVF_TIER_METADATA;
        if (mode == KernelMode) ev->H.Flags |= TGC_EVF_KERNEL_REQUESTOR;
        TgcEventPutString(&b, &ev->KeyPath, keyName);
        if (valueCopy.Buffer && valueCopy.Length) {
            (VOID)TgcEventPutUnsafeBytes(&b, &ev->ValueName, valueCopy.Buffer, valueCopy.Length & ~1u, mode);
        }
        if (capture) {
            (VOID)TgcEventPutUnsafeBytes(&b, &ev->Data, Data, capture, mode);
            if (capture < DataLen) ev->H.Flags |= TGC_EVF_DATA_TRUNCATED;
        }
        TgcEventCommit(&b);
    }
    if (keyName) CmCallbackReleaseKeyObjectIDEx(keyName);
}

static EX_CALLBACK_FUNCTION TgcRegistryCallback;

static NTSTATUS TgcRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2)
{
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    UINT32 tier;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (!TgcEnabled(TGC_EN_REGISTRY) || Argument2 == NULL) return STATUS_SUCCESS;
    tier = TgcProcGetTier(TgcCurrentPid());
    if (tier == TGC_TIER_EXCLUDED) return STATUS_SUCCESS;

    switch (cls) {
    /* ---------------- mutations (pre) ---------------- */
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION i = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, i->ValueName, i->Type, i->Data, i->DataSize, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION i = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, i->ValueName, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreDeleteKey: {
        PREG_DELETE_KEY_INFORMATION i = (PREG_DELETE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, NULL, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION i = (PREG_RENAME_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, i->NewName, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreSaveKey: {         /* reg save HKLM\SAM => credential theft */
        PREG_SAVE_KEY_INFORMATION i = (PREG_SAVE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, NULL, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreRestoreKey: {
        PREG_RESTORE_KEY_INFORMATION i = (PREG_RESTORE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, NULL, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreReplaceKey: {
        PREG_REPLACE_KEY_INFORMATION i = (PREG_REPLACE_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, i->NewFileName, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreLoadKey: {
        PREG_LOAD_KEY_INFORMATION i = (PREG_LOAD_KEY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, i->SourceFile, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }
    case RegNtPreSetKeySecurity: {
        PREG_SET_KEY_SECURITY_INFORMATION i = (PREG_SET_KEY_SECURITY_INFORMATION)Argument2;
        TgcEmitReg(cls, i->Object, NULL, 0, NULL, 0, STATUS_PENDING, TRUE, tier);
        break;
    }

    /* ---------------- create / open / query (post) ---------------- */
    case RegNtPostCreateKeyEx:
    case RegNtPostOpenKeyEx: {
        PREG_POST_OPERATION_INFORMATION p = (PREG_POST_OPERATION_INFORMATION)Argument2;
        if (cls == RegNtPostOpenKeyEx && !TgcEnabled(TGC_EN_REGISTRY_READS)) break;
        if (NT_SUCCESS(p->Status) && p->Object) {
            TgcEmitReg(cls, p->Object, NULL, 0, NULL, 0, p->Status, FALSE, tier);
        }
        break;
    }
    case RegNtPostQueryValueKey: {
        PREG_POST_OPERATION_INFORMATION p = (PREG_POST_OPERATION_INFORMATION)Argument2;
        PREG_QUERY_VALUE_KEY_INFORMATION qi;
        ULONG resultLen = 0;
        if (!TgcEnabled(TGC_EN_REGISTRY_READS)) break;
        qi = (PREG_QUERY_VALUE_KEY_INFORMATION)p->PreInformation;
        if (qi == NULL) break;
        if (NT_SUCCESS(p->Status) && qi->ResultLength) {
            __try {
                if (ExGetPreviousMode() == UserMode) ProbeForRead(qi->ResultLength, sizeof(ULONG), 1);
                resultLen = *qi->ResultLength;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                resultLen = 0;
            }
            if (resultLen > qi->Length) resultLen = qi->Length;
        }
        /* For this class ValueType carries the KEY_VALUE_INFORMATION_CLASS and Data is the
           raw KEY_VALUE_*_INFORMATION structure; the parser decodes it from there. */
        TgcEmitReg(cls, p->Object, qi->ValueName, (UINT32)qi->KeyValueInformationClass,
                   resultLen ? qi->KeyValueInformation : NULL, resultLen, p->Status, FALSE, tier);
        break;
    }
    default:
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS TgcRegistryInit(VOID)
{
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(TGC_ALTITUDE_REG);
    NTSTATUS status = CmRegisterCallbackEx(TgcRegistryCallback, &altitude, g.DriverObject, NULL, &g.RegCookie, NULL);
    if (NT_SUCCESS(status)) g.RegRegistered = TRUE;
    return status;
}

VOID TgcRegistryShutdown(VOID)
{
    if (g.RegRegistered) {
        CmUnRegisterCallback(g.RegCookie);
        g.RegRegistered = FALSE;
    }
}
