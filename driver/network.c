/*
 * network.c - WFP callout sensor.
 *
 *   ALE_AUTH_CONNECT     outbound connect (TCP) / first send (UDP)      -> TGC_NETK_CONNECT
 *   ALE_AUTH_RECV_ACCEPT inbound accept                                  -> TGC_NETK_ACCEPT
 *   ALE_AUTH_LISTEN      listen()                                        -> TGC_NETK_LISTEN
 *   ALE_FLOW_ESTABLISHED flow up; for TCP a flow context is associated
 *                        with the STREAM layer for content capture       -> TGC_NETK_ESTABLISHED
 *   STREAM               TCP payload, both directions                    -> TGC_EV_NET_DATA
 *   flow delete          per-flow byte totals                            -> TGC_EV_NET_FLOW_END
 *
 * All callouts are INSPECTION callouts: they never block or modify traffic.
 * Stream content is captured up to NetCapturePerPacketBytes per indication and
 * NetCapturePerFlowBytes per direction; afterwards only counters are kept.
 * TLS payload is ciphertext here; the first bytes still give SNI / JA3/JA4 input.
 *
 * TODO (phase 2): DATAGRAM_DATA layer for UDP payloads (DNS, QUIC, custom C2) using
 * the same flow-context association; ICMP; raw sockets (ALE_RESOURCE_ASSIGNMENT).
 */
#include "tgc.h"

#pragma warning(push)
#pragma warning(disable: 4201 4324)
#define NDIS630 1
#include <ndis.h>
#include <fwpsk.h>
#pragma warning(pop)
#include <initguid.h>
#include <fwpmk.h>

/* {6B0C3E1A-6E2F-4C7B-9A4D-3F1E5C2B7A00} .. 09 : callout keys; ..FF : sublayer */
#define TGC_GUID(last) { 0x6b0c3e1a, 0x6e2f, 0x4c7b, { 0x9a, 0x4d, 0x3f, 0x1e, 0x5c, 0x2b, 0x7a, last } }
static const GUID TGC_SUBLAYER_KEY = TGC_GUID(0xFF);

#define NOF 0xFFFF

typedef struct _TGC_WFP_LAYER {
    const GUID* LayerKey;
    UINT16      LayerId;
    UINT8       Kind;           /* TGC_NETK_*, 0 = stream */
    UINT8       IsV6;
    UINT16      FLocalAddr, FLocalPort, FRemoteAddr, FRemotePort, FProtocol, FDirection;
    GUID        CalloutKey;
    UINT32      CalloutId;      /* runtime */
} TGC_WFP_LAYER;

static TGC_WFP_LAYER gLayers[] = {
    { &FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPS_LAYER_ALE_AUTH_CONNECT_V4, TGC_NETK_CONNECT, 0,
      FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL, NOF, TGC_GUID(0x00), 0 },
    { &FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPS_LAYER_ALE_AUTH_CONNECT_V6, TGC_NETK_CONNECT, 1,
      FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL, NOF, TGC_GUID(0x01), 0 },
    { &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, TGC_NETK_ACCEPT, 0,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL, NOF, TGC_GUID(0x02), 0 },
    { &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, TGC_NETK_ACCEPT, 1,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL, NOF, TGC_GUID(0x03), 0 },
    { &FWPM_LAYER_ALE_AUTH_LISTEN_V4, FWPS_LAYER_ALE_AUTH_LISTEN_V4, TGC_NETK_LISTEN, 0,
      FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_PORT,
      NOF, NOF, NOF, NOF, TGC_GUID(0x04), 0 },
    { &FWPM_LAYER_ALE_AUTH_LISTEN_V6, FWPS_LAYER_ALE_AUTH_LISTEN_V6, TGC_NETK_LISTEN, 1,
      FWPS_FIELD_ALE_AUTH_LISTEN_V6_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_AUTH_LISTEN_V6_IP_LOCAL_PORT,
      NOF, NOF, NOF, NOF, TGC_GUID(0x05), 0 },
    { &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4, TGC_NETK_ESTABLISHED, 0,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION, TGC_GUID(0x06), 0 },
    { &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6, FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6, TGC_NETK_ESTABLISHED, 1,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT,
      FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL, FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION, TGC_GUID(0x07), 0 },
    { &FWPM_LAYER_STREAM_V4, FWPS_LAYER_STREAM_V4, 0, 0, NOF, NOF, NOF, NOF, NOF, NOF, TGC_GUID(0x08), 0 },
    { &FWPM_LAYER_STREAM_V6, FWPS_LAYER_STREAM_V6, 0, 1, NOF, NOF, NOF, NOF, NOF, NOF, TGC_GUID(0x09), 0 },
};
#define TGC_STREAM_V4 8
#define TGC_STREAM_V6 9

typedef struct _TGC_FLOW_CTX {
    LIST_ENTRY      Link;
    BOOLEAN         Linked;
    UINT64          FlowHandle;
    UINT16          StreamLayerId;
    UINT32          StreamCalloutId;
    UINT64          FlowId;
    UINT32          Pid;
    INT64           EstablishedTime;
    TGC_NET_TUPLE   Tuple;
    volatile LONG64 BytesSent, BytesRecv;
    volatile LONG64 CapturedSend, CapturedRecv;
} TGC_FLOW_CTX, *PTGC_FLOW_CTX;

static PDEVICE_OBJECT  gWfpDevice;
static HANDLE          gEngine;
static HANDLE          gBfeSubscription;
static KSPIN_LOCK      gFlowLock;
static LIST_ENTRY      gFlows;
static volatile LONG64 gNextFlowId;
static BOOLEAN         gNetInitialized;

/* ------------------------------------------------------------------------------- */

static TGC_WFP_LAYER* TgcFindLayer(UINT16 LayerId)
{
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(gLayers); i++) if (gLayers[i].LayerId == LayerId) return &gLayers[i];
    return NULL;
}

static VOID TgcReadAddr(const FWPS_INCOMING_VALUES0* v, UINT16 idx, BOOLEAN v6, UINT8 out[16])
{
    const FWP_VALUE0* val;
    if (idx == NOF) return;
    val = &v->incomingValue[idx].value;
    if (v6) {
        if (val->type == FWP_BYTE_ARRAY16_TYPE && val->byteArray16) RtlCopyMemory(out, val->byteArray16->byteArray16, 16);
    } else {
        UINT32 a = val->uint32;          /* host order */
        out[0] = (UINT8)(a >> 24); out[1] = (UINT8)(a >> 16); out[2] = (UINT8)(a >> 8); out[3] = (UINT8)a;
    }
}

static VOID TgcFillTuple(const FWPS_INCOMING_VALUES0* v, const TGC_WFP_LAYER* L, TGC_NET_TUPLE* t)
{
    RtlZeroMemory(t, sizeof(*t));
    t->AddressFamily = L->IsV6 ? 23 : 2;
    TgcReadAddr(v, L->FLocalAddr, L->IsV6, t->LocalAddress);
    TgcReadAddr(v, L->FRemoteAddr, L->IsV6, t->RemoteAddress);
    if (L->FLocalPort  != NOF) t->LocalPort  = v->incomingValue[L->FLocalPort].value.uint16;
    if (L->FRemotePort != NOF) t->RemotePort = v->incomingValue[L->FRemotePort].value.uint16;
    t->Protocol = (L->FProtocol != NOF) ? v->incomingValue[L->FProtocol].value.uint8 : 6 /* listen = TCP */;
    if (L->FDirection != NOF) {
        t->Direction = (v->incomingValue[L->FDirection].value.uint32 == FWP_DIRECTION_INBOUND) ? 1 : 0;
    } else {
        t->Direction = (L->Kind == TGC_NETK_CONNECT) ? 0 : 1;
    }
}

/* ---------------------------------------------------------------------------------
 * ALE classify (<= DISPATCH_LEVEL)
 * ------------------------------------------------------------------------------- */
static VOID NTAPI TgcAleClassify(const FWPS_INCOMING_VALUES0* inFixedValues,
                                 const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                 VOID* layerData, const VOID* classifyContext, const FWPS_FILTER2* filter,
                                 UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut)
{
    TGC_WFP_LAYER* L;
    UINT32 pid = 0, tier;
    TGC_BUILDER b;
    TGC_NET_CONNECTION* ev;
    TGC_NET_TUPLE tuple;
    const FWP_BYTE_BLOB* app = NULL;
    UINT32 appLen = 0;
    UINT64 flowId = 0;
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) classifyOut->actionType = FWP_ACTION_CONTINUE;
    if (!TgcEnabled(TGC_EN_NETWORK)) return;

    L = TgcFindLayer(inFixedValues->layerId);
    if (L == NULL) return;

    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) pid = (UINT32)inMetaValues->processId;
    tier = TgcProcGetTier(pid);
    if (tier == TGC_TIER_EXCLUDED) return;

    TgcFillTuple(inFixedValues, L, &tuple);
    if (FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_PATH) && inMetaValues->processPath) {
        app = inMetaValues->processPath;
        appLen = app->size;
        if (appLen >= 2 && ((const WCHAR*)app->data)[appLen / 2 - 1] == L'\0') appLen -= 2;
    }

    /* TCP flow up: associate a context with the stream layer to receive payload. */
    if (L->Kind == TGC_NETK_ESTABLISHED && tuple.Protocol == 6 && tier == TGC_TIER_FULL &&
        TgcEnabled(TGC_EN_NET_CONTENT) &&
        FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_FLOW_HANDLE)) {
        TGC_WFP_LAYER* S = &gLayers[L->IsV6 ? TGC_STREAM_V6 : TGC_STREAM_V4];
        PTGC_FLOW_CTX fc = (PTGC_FLOW_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TGC_FLOW_CTX), TGC_TAG_FLOW);
        if (fc && S->CalloutId) {
            KIRQL irql;
            LARGE_INTEGER now;
            KeQuerySystemTimePrecise(&now);
            fc->FlowHandle      = inMetaValues->flowHandle;
            fc->StreamLayerId   = S->LayerId;
            fc->StreamCalloutId = S->CalloutId;
            fc->FlowId          = (UINT64)InterlockedIncrement64(&gNextFlowId);
            fc->Pid             = pid;
            fc->EstablishedTime = now.QuadPart;
            fc->Tuple           = tuple;

            KeAcquireSpinLock(&gFlowLock, &irql);
            InsertTailList(&gFlows, &fc->Link);
            fc->Linked = TRUE;
            KeReleaseSpinLock(&gFlowLock, irql);

            if (NT_SUCCESS(FwpsFlowAssociateContext0(fc->FlowHandle, fc->StreamLayerId, fc->StreamCalloutId,
                                                     (UINT64)(ULONG_PTR)fc))) {
                flowId = fc->FlowId;
            } else {
                KeAcquireSpinLock(&gFlowLock, &irql);
                RemoveEntryList(&fc->Link);
                KeReleaseSpinLock(&gFlowLock, irql);
                ExFreePoolWithTag(fc, TGC_TAG_FLOW);
            }
        } else if (fc) {
            ExFreePoolWithTag(fc, TGC_TAG_FLOW);
        }
    }

    ev = (TGC_NET_CONNECTION*)TgcEventBegin(&b, TGC_EV_NET_CONNECTION, sizeof(*ev), appLen, pid, 0);
    if (ev == NULL) return;
    ev->Kind   = L->Kind;
    ev->FlowId = flowId;
    ev->Tuple  = tuple;
    if (appLen) TgcEventPutBytes(&b, &ev->AppPath, app->data, appLen);
    TgcEventCommit(&b);
}

/* ---------------------------------------------------------------------------------
 * Stream classify (DISPATCH_LEVEL) - TCP payload
 * ------------------------------------------------------------------------------- */
static VOID NTAPI TgcStreamClassify(const FWPS_INCOMING_VALUES0* inFixedValues,
                                    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                    VOID* layerData, const VOID* classifyContext, const FWPS_FILTER2* filter,
                                    UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut)
{
    FWPS_STREAM_CALLOUT_IO_PACKET0* pkt = (FWPS_STREAM_CALLOUT_IO_PACKET0*)layerData;
    PTGC_FLOW_CTX fc = (PTGC_FLOW_CTX)(ULONG_PTR)flowContext;
    FWPS_STREAM_DATA0* sd;
    BOOLEAN send;
    SIZE_T len, copied = 0;
    UINT64 offset, already, perFlow;
    UINT32 copy;
    TGC_BUILDER b;
    TGC_NET_DATA* ev;
    PVOID dst;
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);

    if (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) classifyOut->actionType = FWP_ACTION_CONTINUE;
    if (pkt == NULL || fc == NULL) return;
    pkt->streamAction = FWPS_STREAM_ACTION_NONE;

    sd = pkt->streamData;
    if (sd == NULL || sd->dataLength == 0) return;
    len  = sd->dataLength;
    send = (sd->flags & FWPS_STREAM_FLAG_SEND) != 0;

    offset  = (UINT64)InterlockedAdd64(send ? &fc->BytesSent : &fc->BytesRecv, (LONG64)len) - len;
    if (!TgcEnabled(TGC_EN_NET_CONTENT)) return;

    perFlow = g.Config.NetCapturePerFlowBytes;
    already = (UINT64)(send ? fc->CapturedSend : fc->CapturedRecv);
    if (already >= perFlow) return;                         /* counters only from here */
    copy = TgcMin32(len, g.Config.NetCapturePerPacketBytes);
    copy = TgcMin32(copy, perFlow - already);
    if (copy == 0) return;

    ev = (TGC_NET_DATA*)TgcEventBegin(&b, TGC_EV_NET_DATA, sizeof(*ev), copy, fc->Pid, 0);
    if (ev == NULL) return;
    ev->FlowId          = fc->FlowId;
    ev->StreamOffset    = offset;
    ev->Direction       = send ? TGC_NETD_SEND : TGC_NETD_RECV;
    ev->IndicatedLength = (UINT32)len;
    ev->Tuple           = fc->Tuple;

    dst = TgcEventReserve(&b, &ev->Data, copy);
    if (dst) {
        FwpsCopyStreamDataToBuffer0(sd, dst, ev->Data.Length, &copied);
        ev->Data.Length = (UINT32)copied;
        InterlockedAdd64(send ? &fc->CapturedSend : &fc->CapturedRecv, (LONG64)copied);
    }
    if (copied < len) ev->H.Flags |= TGC_EVF_DATA_TRUNCATED;
    TgcEventCommit(&b);
}

static NTSTATUS NTAPI TgcNotify(FWPS_CALLOUT_NOTIFY_TYPE notifyType, const GUID* filterKey, FWPS_FILTER2* filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* Called by WFP when the flow ends or the context is removed (<= DISPATCH_LEVEL). */
static VOID NTAPI TgcFlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext)
{
    PTGC_FLOW_CTX fc = (PTGC_FLOW_CTX)(ULONG_PTR)flowContext;
    KIRQL irql;
    TGC_BUILDER b;
    TGC_NET_FLOW_END* ev;
    UNREFERENCED_PARAMETER(layerId);
    UNREFERENCED_PARAMETER(calloutId);
    if (fc == NULL) return;

    KeAcquireSpinLock(&gFlowLock, &irql);
    if (fc->Linked) { RemoveEntryList(&fc->Link); fc->Linked = FALSE; }
    KeReleaseSpinLock(&gFlowLock, irql);

    ev = (TGC_NET_FLOW_END*)TgcEventBegin(&b, TGC_EV_NET_FLOW_END, sizeof(*ev), 0, fc->Pid, 0);
    if (ev) {
        ev->FlowId          = fc->FlowId;
        ev->BytesSent       = (UINT64)fc->BytesSent;
        ev->BytesReceived   = (UINT64)fc->BytesRecv;
        ev->EstablishedTime = fc->EstablishedTime;
        ev->Tuple           = fc->Tuple;
        TgcEventCommit(&b);
    }
    ExFreePoolWithTag(fc, TGC_TAG_FLOW);
}

/* ---------------------------------------------------------------------------------
 * Management objects (dynamic session: removed automatically when gEngine closes)
 * ------------------------------------------------------------------------------- */
static NTSTATUS TgcAddFilters(VOID)
{
    FWPM_SESSION0 session;
    FWPM_SUBLAYER0 sub;
    NTSTATUS status;
    ULONG i;

    if (gEngine) return STATUS_SUCCESS;
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &gEngine);
    if (!NT_SUCCESS(status)) { gEngine = NULL; return status; }

    status = FwpmTransactionBegin0(gEngine, 0);
    if (!NT_SUCCESS(status)) goto fail;

    RtlZeroMemory(&sub, sizeof(sub));
    sub.subLayerKey      = TGC_SUBLAYER_KEY;
    sub.displayData.name = (wchar_t*)L"TheGreatCollector telemetry";
    sub.weight           = 0;
    status = FwpmSubLayerAdd0(gEngine, &sub, NULL);
    if (!NT_SUCCESS(status)) goto abort;

    for (i = 0; i < RTL_NUMBER_OF(gLayers); i++) {
        FWPM_CALLOUT0 c;
        FWPM_FILTER0 f;
        RtlZeroMemory(&c, sizeof(c));
        c.calloutKey       = gLayers[i].CalloutKey;
        c.displayData.name = (wchar_t*)L"TheGreatCollector callout";
        c.applicableLayer  = *gLayers[i].LayerKey;
        status = FwpmCalloutAdd0(gEngine, &c, NULL, NULL);
        if (!NT_SUCCESS(status)) goto abort;

        RtlZeroMemory(&f, sizeof(f));
        f.layerKey          = *gLayers[i].LayerKey;
        f.subLayerKey       = TGC_SUBLAYER_KEY;
        f.displayData.name = (wchar_t*)L"TheGreatCollector inspect";
        f.action.type       = FWP_ACTION_CALLOUT_INSPECTION;
        f.action.calloutKey = gLayers[i].CalloutKey;
        f.weight.type       = FWP_EMPTY;          /* BFE assigns */
        status = FwpmFilterAdd0(gEngine, &f, NULL, NULL);
        if (!NT_SUCCESS(status)) goto abort;
    }

    status = FwpmTransactionCommit0(gEngine);
    if (NT_SUCCESS(status)) return STATUS_SUCCESS;
abort:
    FwpmTransactionAbort0(gEngine);
fail:
    FwpmEngineClose0(gEngine);
    gEngine = NULL;
    TGC_LOG("WFP filter setup failed 0x%08X", status);
    return status;
}

/* The driver may start before the Base Filtering Engine; add filters when it comes up. */
static VOID NTAPI TgcBfeStateChange(VOID* context, FWPM_SERVICE_STATE newState)
{
    UNREFERENCED_PARAMETER(context);
    if (newState == FWPM_SERVICE_RUNNING) (VOID)TgcAddFilters();
}

_Use_decl_annotations_
NTSTATUS TgcNetInit(PDRIVER_OBJECT DriverObject)
{
    NTSTATUS status;
    ULONG i;

    KeInitializeSpinLock(&gFlowLock);
    InitializeListHead(&gFlows);
    gNetInitialized = TRUE;

    status = IoCreateDevice(DriverObject, 0, NULL, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &gWfpDevice);
    if (!NT_SUCCESS(status)) return status;

    for (i = 0; i < RTL_NUMBER_OF(gLayers); i++) {
        FWPS_CALLOUT2 c;
        RtlZeroMemory(&c, sizeof(c));
        c.calloutKey = gLayers[i].CalloutKey;
        if (gLayers[i].Kind == 0) {
            c.classifyFn   = TgcStreamClassify;
            c.flowDeleteFn = TgcFlowDelete;
            c.flags        = FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW;   /* only flows we tagged */
        } else {
            c.classifyFn   = TgcAleClassify;
        }
        c.notifyFn = TgcNotify;
        status = FwpsCalloutRegister2(gWfpDevice, &c, &gLayers[i].CalloutId);
        if (!NT_SUCCESS(status)) {
            TGC_LOG("FwpsCalloutRegister2[%lu] 0x%08X", i, status);
            gLayers[i].CalloutId = 0;
            return status;
        }
    }

    if (FwpmBfeStateGet0() == FWPM_SERVICE_RUNNING) {
        status = TgcAddFilters();
    } else {
        status = FwpmBfeStateSubscribeChanges0(gWfpDevice, TgcBfeStateChange, NULL, &gBfeSubscription);
    }
    return status;
}

VOID TgcNetShutdown(VOID)
{
    ULONG i;
    KIRQL irql;

    if (!gNetInitialized) return;
    if (gBfeSubscription) { FwpmBfeStateUnsubscribeChanges0(gBfeSubscription); gBfeSubscription = NULL; }
    if (gEngine)          { FwpmEngineClose0(gEngine); gEngine = NULL; }

    /* Detach every live flow context; WFP calls TgcFlowDelete for each. */
    for (;;) {
        PTGC_FLOW_CTX fc;
        UINT64 handle; UINT16 layer; UINT32 callout;
        KeAcquireSpinLock(&gFlowLock, &irql);
        if (IsListEmpty(&gFlows)) { KeReleaseSpinLock(&gFlowLock, irql); break; }
        fc = CONTAINING_RECORD(gFlows.Flink, TGC_FLOW_CTX, Link);
        handle = fc->FlowHandle; layer = fc->StreamLayerId; callout = fc->StreamCalloutId;
        KeReleaseSpinLock(&gFlowLock, irql);
        if (!NT_SUCCESS(FwpsFlowRemoveContext0(handle, layer, callout))) {
            /* Flow already being torn down by WFP (TgcFlowDelete may be running now).
               Only unlink if it is still the list head, so we never touch freed memory. */
            KeAcquireSpinLock(&gFlowLock, &irql);
            if (!IsListEmpty(&gFlows) && gFlows.Flink == &fc->Link) {
                RemoveEntryList(&fc->Link);
                fc->Linked = FALSE;
            }
            KeReleaseSpinLock(&gFlowLock, irql);
        }
    }

    for (i = 0; i < RTL_NUMBER_OF(gLayers); i++) {
        if (gLayers[i].CalloutId) {
            (VOID)FwpsCalloutUnregisterById0(gLayers[i].CalloutId);
            gLayers[i].CalloutId = 0;
        }
    }
    if (gWfpDevice) { IoDeleteDevice(gWfpDevice); gWfpDevice = NULL; }
    gNetInitialized = FALSE;
}
