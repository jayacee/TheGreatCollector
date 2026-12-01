/*
 * comm.c - driver <-> service channel (filter communication port).
 *
 * Hardening:
 *   1. Port DACL from FltBuildDefaultSecurityDescriptor: SYSTEM + Administrators only.
 *   2. MaxConnections = 1: a second (rogue) consumer cannot attach while the service runs.
 *   3. Connect callback requires: correct magic/version, caller token == LocalSystem,
 *      and (if configured) the caller's image path ends with AllowedClientImage.
 *   4. The connected PID is excluded from tracing (no feedback loops) and, with
 *      TGC_EN_SELF_PROTECT, its process/thread handles are stripped of
 *      terminate / inject / suspend rights (objcb.c).
 *   5. All user buffers are probed and accessed under SEH; sizes validated.
 * The service additionally checks that it is talking to the genuine driver by
 * verifying the driver image signature before connecting (service side).
 */
#include "tgc.h"

static BOOLEAN TgcIsCallerLocalSystem(VOID)
{
    SECURITY_SUBJECT_CONTEXT sc;
    PACCESS_TOKEN token;
    PTOKEN_USER tu = NULL;
    BOOLEAN result = FALSE;

    SeCaptureSubjectContext(&sc);
    token = SeQuerySubjectContextToken(&sc);
    if (token && NT_SUCCESS(SeQueryInformationToken(token, TokenUser, (PVOID*)&tu)) && tu) {
        result = RtlEqualSid(tu->User.Sid, SeExports->SeLocalSystemSid);
        ExFreePool(tu);
    }
    SeReleaseSubjectContext(&sc);
    return result;
}

static BOOLEAN TgcCallerImageAllowed(VOID)
{
    PUNICODE_STRING image = NULL;
    BOOLEAN ok = FALSE;
    UNICODE_STRING tail;

    if (g.AllowedClientImage.Length == 0) return TRUE;   /* not configured (dev builds) */
    if (!NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &image)) || image == NULL) return FALSE;

    if (image->Length >= g.AllowedClientImage.Length) {
        tail.Buffer = (PWCH)((PUCHAR)image->Buffer + image->Length - g.AllowedClientImage.Length);
        tail.Length = tail.MaximumLength = g.AllowedClientImage.Length;
        ok = RtlEqualUnicodeString(&tail, &g.AllowedClientImage, TRUE);
    }
    ExFreePool(image);
    return ok;
}

static NTSTATUS FLTAPI TgcPortConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie, PVOID ConnectionContext,
                                      ULONG SizeOfContext, PVOID* ConnectionPortCookie)
{
    TGC_CONNECT_CONTEXT ctx;
    UNREFERENCED_PARAMETER(ServerPortCookie);

    *ConnectionPortCookie = NULL;
    if (ConnectionContext == NULL || SizeOfContext < sizeof(ctx)) return STATUS_INVALID_PARAMETER;

    __try {
        RtlCopyMemory(&ctx, ConnectionContext, sizeof(ctx));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (ctx.Magic != TGC_CONNECT_MAGIC || ctx.Version != TGC_PROTOCOL_VERSION) return STATUS_REVISION_MISMATCH;
    if (!TgcIsCallerLocalSystem()) return STATUS_ACCESS_DENIED;
    if (!TgcCallerImageAllowed()) return STATUS_ACCESS_DENIED;

    g.ClientPort = ClientPort;
    InterlockedExchange(&g.ClientPid, (LONG)TgcCurrentPid());
    TGC_LOG("service connected, pid %lu", (ULONG)g.ClientPid);
    return STATUS_SUCCESS;
}

static VOID FLTAPI TgcPortDisconnect(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(g.Filter, &g.ClientPort);
    InterlockedExchange(&g.ClientPid, 0);
    TGC_LOG("service disconnected%s", "");
}

static NTSTATUS TgcApplyConfig(const TGC_CONFIG* c)
{
    /* clamp everything; a record must always fit in TGC_MAX_EVENT_SIZE */
    const UINT32 maxCapture = TGC_MAX_EVENT_SIZE / 2;
    if (c->DefaultTier > TGC_TIER_EXCLUDED) return STATUS_INVALID_PARAMETER;

    g.Config.FileReadCaptureBytes     = TgcMin32(c->FileReadCaptureBytes, maxCapture);
    g.Config.FileWriteCaptureBytes    = TgcMin32(c->FileWriteCaptureBytes, maxCapture);
    g.Config.SetInfoCaptureBytes      = TgcMin32(c->SetInfoCaptureBytes, 64 * 1024);
    g.Config.RegistryCaptureBytes     = TgcMin32(c->RegistryCaptureBytes, maxCapture);
    g.Config.NetCapturePerPacketBytes = TgcMin32(c->NetCapturePerPacketBytes, maxCapture);
    g.Config.NetCapturePerFlowBytes   = c->NetCapturePerFlowBytes;
    g.Config.MaxQueueBytes            = c->MaxQueueBytes < (8ull << 20) ? (8ull << 20)
                                      : (c->MaxQueueBytes > (1ull << 30) ? (1ull << 30) : c->MaxQueueBytes);
    g.Config.DefaultTier              = c->DefaultTier;
    /* NB: network/registry/ob registrations happen at load; the mask only gates emission. */
    InterlockedExchange((volatile LONG*)&g.Config.EnableMask, (LONG)c->EnableMask);
    return STATUS_SUCCESS;
}

static NTSTATUS FLTAPI TgcPortMessage(PVOID PortCookie, PVOID InputBuffer, ULONG InputBufferLength,
                                      PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnOutputBufferLength)
{
    TGC_COMMAND cmd;
    NTSTATUS status = STATUS_SUCCESS;
    KPROCESSOR_MODE mode = ExGetPreviousMode();
    UNREFERENCED_PARAMETER(PortCookie);

    *ReturnOutputBufferLength = 0;
    if (InputBuffer == NULL || InputBufferLength < (ULONG)FIELD_OFFSET(TGC_COMMAND, u)) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(&cmd, sizeof(cmd));
    __try {
        if (mode == UserMode) ProbeForRead(InputBuffer, InputBufferLength, 1);
        RtlCopyMemory(&cmd, InputBuffer, InputBufferLength < sizeof(cmd) ? InputBufferLength : sizeof(cmd));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    switch (cmd.Command) {
    case TGC_CMD_GET_EVENTS: {
        TGC_EVENTS_REPLY reply;
        PUCHAR out = (PUCHAR)OutputBuffer;
        if (out == NULL || OutputBufferLength < sizeof(TGC_EVENTS_REPLY) + TGC_MAX_EVENT_SIZE) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        __try {
            if (mode == UserMode) ProbeForWrite(out, OutputBufferLength, 1);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
        status = TgcQueueDrain(out + sizeof(TGC_EVENTS_REPLY),
                               OutputBufferLength - (ULONG)sizeof(TGC_EVENTS_REPLY),
                               cmd.u.GetEvents.TimeoutMs, &reply);
        __try {
            RtlCopyMemory(out, &reply, sizeof(reply));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
        *ReturnOutputBufferLength = (ULONG)sizeof(reply) + reply.BytesReturned;
        break;
    }
    case TGC_CMD_SET_CONFIG:
        if (InputBufferLength < (ULONG)FIELD_OFFSET(TGC_COMMAND, u) + sizeof(TGC_CONFIG)) return STATUS_INVALID_PARAMETER;
        status = TgcApplyConfig(&cmd.u.Config);
        break;

    case TGC_CMD_SET_PROCESS_POLICY:
        status = TgcProcSetTier(cmd.u.Policy.ProcessId, cmd.u.Policy.CreateTime, cmd.u.Policy.Tier)
               ? STATUS_SUCCESS : STATUS_NOT_FOUND;
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
    }
    return status;
}

NTSTATUS TgcCommInit(VOID)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING name = RTL_CONSTANT_STRING(TGC_PORT_NAME);
    NTSTATUS status;

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) return status;

    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
    status = FltCreateCommunicationPort(g.Filter, &g.ServerPort, &oa, NULL,
                                        TgcPortConnect, TgcPortDisconnect, TgcPortMessage, 1);
    FltFreeSecurityDescriptor(sd);
    return status;
}

VOID TgcCommShutdown(VOID)
{
    TgcQueueWakeAll();             /* release a blocked GET_EVENTS quickly */
    if (g.ServerPort) {
        FltCloseCommunicationPort(g.ServerPort);
        g.ServerPort = NULL;
    }
}
