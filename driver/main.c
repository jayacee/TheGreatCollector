/*
 * main.c - DriverEntry / unload, configuration.
 *
 * Load order matters: queue + process table first (every sensor depends on them),
 * then the minifilter object (comm port needs it), then the callbacks, and filtering
 * starts last. Optional sensors (Ob, registry, WFP) failing is logged, not fatal,
 * so a partially working sensor still produces a baseline.
 *
 * Registry configuration (HKLM\SYSTEM\CurrentControlSet\Services\TgcDriver\Parameters):
 *   AllowedClientImage   REG_SZ     path suffix of the service exe, e.g.
 *                                   "\Program Files\TheGreatCollector\TheGreatCollector.exe"
 *   EnableMask           REG_DWORD  TGC_EN_* (default TGC_EN_ALL)
 *   MaxQueueMB           REG_DWORD  default 128
 * The service overrides capture sizes with TGC_CMD_SET_CONFIG after it connects.
 */
#include "tgc.h"

TGC_GLOBALS g;

DRIVER_INITIALIZE DriverEntry;
NTSTATUS FLTAPI TgcFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

static VOID TgcConfigDefaults(TGC_CONFIG* c)
{
    c->EnableMask               = TGC_EN_ALL;
    c->DefaultTier              = TGC_TIER_FULL;     /* collect until told otherwise */
    c->FileReadCaptureBytes     = 4096;
    c->FileWriteCaptureBytes    = 4096;
    c->SetInfoCaptureBytes      = 1024;
    c->RegistryCaptureBytes     = 4096;
    c->NetCapturePerPacketBytes = 4096;
    c->NetCapturePerFlowBytes   = 64 * 1024;
    c->MaxQueueBytes            = 128ull << 20;
}

static NTSTATUS TgcReadParam(HANDLE Key, PCWSTR Name, PKEY_VALUE_PARTIAL_INFORMATION* Out)
{
    UNICODE_STRING n;
    ULONG len = 0;
    NTSTATUS status;
    PKEY_VALUE_PARTIAL_INFORMATION kv;

    *Out = NULL;
    RtlInitUnicodeString(&n, Name);
    status = ZwQueryValueKey(Key, &n, KeyValuePartialInformation, NULL, 0, &len);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) return status;
    kv = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePool2(POOL_FLAG_PAGED, len, TGC_TAG);
    if (kv == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = ZwQueryValueKey(Key, &n, KeyValuePartialInformation, kv, len, &len);
    if (!NT_SUCCESS(status)) { ExFreePoolWithTag(kv, TGC_TAG); return status; }
    *Out = kv;
    return STATUS_SUCCESS;
}

static VOID TgcLoadRegistryConfig(PUNICODE_STRING RegistryPath)
{
    OBJECT_ATTRIBUTES oa;
    HANDLE svc = NULL, params = NULL;
    UNICODE_STRING sub = RTL_CONSTANT_STRING(L"Parameters");
    PKEY_VALUE_PARTIAL_INFORMATION kv;

    InitializeObjectAttributes(&oa, RegistryPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&svc, KEY_READ, &oa))) return;
    InitializeObjectAttributes(&oa, &sub, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, svc, NULL);
    if (!NT_SUCCESS(ZwOpenKey(&params, KEY_READ, &oa))) { ZwClose(svc); return; }

    if (NT_SUCCESS(TgcReadParam(params, L"EnableMask", &kv))) {
        if (kv->Type == REG_DWORD && kv->DataLength == sizeof(ULONG)) g.Config.EnableMask = *(PULONG)kv->Data;
        ExFreePoolWithTag(kv, TGC_TAG);
    }
    if (NT_SUCCESS(TgcReadParam(params, L"MaxQueueMB", &kv))) {
        if (kv->Type == REG_DWORD && kv->DataLength == sizeof(ULONG)) {
            ULONG mb = *(PULONG)kv->Data;
            if (mb >= 8 && mb <= 1024) g.Config.MaxQueueBytes = (UINT64)mb << 20;
        }
        ExFreePoolWithTag(kv, TGC_TAG);
    }
    if (NT_SUCCESS(TgcReadParam(params, L"AllowedClientImage", &kv))) {
        if (kv->Type == REG_SZ && kv->DataLength >= sizeof(WCHAR)) {
            USHORT bytes = (USHORT)(kv->DataLength - sizeof(WCHAR));   /* drop NUL */
            g.AllowedClientImage.Buffer = (PWCH)ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes + sizeof(WCHAR), TGC_TAG);
            if (g.AllowedClientImage.Buffer) {
                RtlCopyMemory(g.AllowedClientImage.Buffer, kv->Data, bytes);
                g.AllowedClientImage.Length = bytes;
                g.AllowedClientImage.MaximumLength = bytes + sizeof(WCHAR);
            }
        }
        ExFreePoolWithTag(kv, TGC_TAG);
    }
    ZwClose(params);
    ZwClose(svc);
}

static VOID TgcTeardown(VOID)
{
    InterlockedExchange(&g.Unloading, 1);
    TgcNetShutdown();
    TgcRegistryShutdown();
    TgcObCallbacksShutdown();
    TgcProcessCallbacksShutdown();
    TgcCommShutdown();
    if (g.Filter) { FltUnregisterFilter(g.Filter); g.Filter = NULL; }   /* waits for in-flight ops */
    if (g.IoCtxLookasideInit) { ExDeleteNPagedLookasideList(&g.IoCtxLookaside); g.IoCtxLookasideInit = FALSE; }
    TgcQueueShutdown();
    TgcProcShutdown();
    if (g.AllowedClientImage.Buffer) { ExFreePoolWithTag(g.AllowedClientImage.Buffer, TGC_TAG); RtlZeroMemory(&g.AllowedClientImage, sizeof(UNICODE_STRING)); }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    RtlZeroMemory(&g, sizeof(g));
    g.DriverObject = DriverObject;
    TgcConfigDefaults(&g.Config);
    TgcLoadRegistryConfig(RegistryPath);

    TgcQueueInit();
    TgcProcInit();
    ExInitializeNPagedLookasideList(&g.IoCtxLookaside, NULL, NULL, POOL_NX_ALLOCATION,
                                    TgcIoContextSize, TGC_TAG_IOCTX, 0);
    g.IoCtxLookasideInit = TRUE;

    status = FltRegisterFilter(DriverObject, &TgcFilterRegistration, &g.Filter);
    if (!NT_SUCCESS(status)) { TGC_LOG("FltRegisterFilter 0x%08X", status); goto fail; }

    status = TgcCommInit();
    if (!NT_SUCCESS(status)) { TGC_LOG("comm port 0x%08X", status); goto fail; }

    status = TgcProcessCallbacksInit();
    if (!NT_SUCCESS(status)) goto fail;   /* core sensor: fatal */

    status = TgcObCallbacksInit();
    if (!NT_SUCCESS(status)) TGC_LOG("ObRegisterCallbacks 0x%08X (handle sensor + self-protection off)", status);

    status = TgcRegistryInit();
    if (!NT_SUCCESS(status)) TGC_LOG("CmRegisterCallbackEx 0x%08X (registry sensor off)", status);

    status = TgcNetInit(DriverObject);
    if (!NT_SUCCESS(status)) { TGC_LOG("WFP init 0x%08X (network sensor off)", status); TgcNetShutdown(); }

    status = FltStartFiltering(g.Filter);
    if (!NT_SUCCESS(status)) { TGC_LOG("FltStartFiltering 0x%08X", status); goto fail; }

    TGC_LOG("loaded, mask 0x%08X", g.Config.EnableMask);
    return STATUS_SUCCESS;

fail:
    TgcTeardown();
    return status;
}

NTSTATUS FLTAPI TgcFilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    /* Production hardening: return STATUS_FLT_DO_NOT_DETACH unless FLTFL_FILTER_UNLOAD_MANDATORY
       is set, so `fltmc unload` by an admin cannot silently blind the sensor. Keep unload
       enabled while developing. */
    TgcTeardown();
    return STATUS_SUCCESS;
}
