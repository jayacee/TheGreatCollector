/*
 * tgc_protocol.h - TheGreatCollector wire protocol.
 *
 * Shared by the kernel driver (C), the collector service (C++) and pipe clients.
 * Every record on every hop (driver -> service -> pipe -> SIEM forwarder) uses the
 * same self-describing, length-prefixed layout:
 *
 *     [TGC_EVENT_HEADER][fixed per-type fields][variable data area]
 *
 * Variable-length fields (strings, SIDs, captured content) are described by a
 * TGC_VAR {Offset, Length} pair whose Offset is relative to the start of the record
 * header. Strings are UTF-16LE, *not* NUL terminated, Length in bytes.
 * Records are 8-byte aligned; Header.Size is the aligned total size.
 *
 * All integers little-endian. Ports in host order. IPv4 addresses are stored in the
 * first 4 bytes of a 16-byte array in network byte order.
 */
#pragma once

#if !defined(_KERNEL_MODE) && !defined(_NTDDK_) && !defined(_NTIFS_) && !defined(_WDMDDK_)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

#define TGC_PROTOCOL_VERSION      1u
#define TGC_PORT_NAME             L"\\TheGreatCollectorPort"
#define TGC_PIPE_NAME             L"\\\\.\\pipe\\TheGreatCollector"
#define TGC_CONNECT_MAGIC         0x31434754u   /* 'TGC1' */
#define TGC_HANDSHAKE_MAGIC       0x53484754u   /* 'TGHS' */

#define TGC_ALIGN8(x)             (((x) + 7u) & ~7u)
#define TGC_MAX_EVENT_SIZE        (512u * 1024u)        /* hard cap on one record    */
#define TGC_MIN_READ_BUFFER       (2u * 1024u * 1024u)  /* service GET_EVENTS buffer */

#pragma pack(push, 8)

typedef struct _TGC_VAR {
    UINT32 Offset;      /* from start of record header; 0 when absent */
    UINT32 Length;      /* bytes */
} TGC_VAR;

/* ---------------------------------------------------------------------------------
 * Record header
 * ------------------------------------------------------------------------------- */
#define TGC_EVF_DATA_TRUNCATED     0x0001  /* captured content shorter than the operation */
#define TGC_EVF_STRING_TRUNCATED   0x0002
#define TGC_EVF_KERNEL_REQUESTOR   0x0004  /* RequestorMode == KernelMode               */
#define TGC_EVF_PAGING_IO          0x0008
#define TGC_EVF_FAST_IO            0x0010
#define TGC_EVF_PRE_OPERATION      0x0020  /* emitted before completion; Status unknown */
#define TGC_EVF_DATA_UNAVAILABLE   0x0040  /* content wanted but buffer not safely readable */
#define TGC_EVF_TIER_METADATA      0x0080  /* content deliberately not captured (policy) */
#define TGC_EVF_SRC_ETW            0x0100  /* user-mode build: derived from kernel/user ETW   */
#define TGC_EVF_SRC_INPROC         0x0200  /* from tgcsensor.dll inside the subject process   */
#define TGC_EVF_UNTRUSTED          0x0400  /* producer controlled by the subject (INPROC)     */
#define TGC_EVF_RECONSTRUCTED      0x0800  /* content re-read after the fact, not the I/O buf */
#define TGC_EVF_SRC_PACKET         0x1000  /* content from packet capture                     */
#define TGC_EVF_SRC_EVENTLOG       0x2000
#define TGC_EVF_FROM_SERVICE       0x8000  /* produced by the user-mode service          */

typedef struct _TGC_EVENT_HEADER {
    UINT32 Size;        /* total aligned record size incl. header */
    UINT16 Type;        /* TGC_EVENT_TYPE */
    UINT16 Flags;       /* TGC_EVF_* */
    UINT64 Sequence;    /* per-producer monotonic; gaps == drops */
    INT64  Timestamp;   /* UTC FILETIME (100ns since 1601) */
    UINT32 ProcessId;   /* acting process (see per-type notes) */
    UINT32 ThreadId;
} TGC_EVENT_HEADER;
C_ASSERT(sizeof(TGC_EVENT_HEADER) == 32);

typedef enum _TGC_EVENT_TYPE {
    /* ---- kernel driver ---- */
    TGC_EV_PROCESS_CREATE   = 1,
    TGC_EV_PROCESS_EXIT     = 2,
    TGC_EV_THREAD_CREATE    = 3,
    TGC_EV_THREAD_EXIT      = 4,
    TGC_EV_IMAGE_LOAD       = 5,
    TGC_EV_HANDLE_OP        = 6,
    TGC_EV_FILE_CREATE      = 7,
    TGC_EV_FILE_READ        = 8,
    TGC_EV_FILE_WRITE       = 9,
    TGC_EV_FILE_SETINFO     = 10,
    TGC_EV_FILE_CLEANUP     = 11,
    TGC_EV_FILE_SECTION     = 12,
    TGC_EV_REGISTRY         = 13,
    TGC_EV_NET_CONNECTION   = 14,
    TGC_EV_NET_DATA         = 15,
    TGC_EV_NET_FLOW_END     = 16,

    /* ---- user-mode service ---- */
    TGC_EV_IMAGE_ANALYSIS   = 0x1000,
    TGC_EV_POLICY_DECISION  = 0x1001,
    TGC_EV_SNAP_PROCESS     = 0x1002,
    TGC_EV_SNAP_MODULE      = 0x1003,
    TGC_EV_SNAP_HANDLE      = 0x1004,
    TGC_EV_SNAP_SOCKET      = 0x1005,
    TGC_EV_SNAP_MEMREGION   = 0x1006,
    TGC_EV_ETW              = 0x1007,
    TGC_EV_SENSOR_STATS     = 0x1008,

    /* ---- user-mode sensor (BLUEPRINT-USERMODE.md section 8) ---- */
    TGC_EV_CONTENT          = 0x2000,
    TGC_EV_COVERAGE         = 0x2006,
    TGC_EV_USN              = 0x2007,
    TGC_EV_SCRIPT           = 0x200D,
    TGC_EV_DNS              = 0x200E,
    TGC_EV_TASK             = 0x200F,
    TGC_EV_AGGREGATE        = 0x2010,
} TGC_EVENT_TYPE;

/* ---------------------------------------------------------------------------------
 * Kernel records
 * ------------------------------------------------------------------------------- */
#define TGC_PCF_SUBSYSTEM_PROCESS      0x1   /* WSL / pico */
#define TGC_PCF_FILE_OPEN_NAME_VALID   0x2

typedef struct _TGC_PROCESS_CREATE {
    TGC_EVENT_HEADER H;           /* H.ProcessId = NEW process, H.ThreadId = 0 */
    UINT32  ParentProcessId;      /* "logical" parent (may be spoofed)          */
    UINT32  CreatorProcessId;     /* real creator; != Parent => PPID spoofing   */
    UINT32  CreatorThreadId;
    UINT32  SessionId;
    INT64   CreateTime;           /* (ProcessId, CreateTime) is a unique key    */
    UINT64  AuthenticationId;     /* logon session LUID                         */
    UINT32  IntegrityRid;         /* 0x1000 low .. 0x4000 system; 0 unknown     */
    UINT32  ProcFlags;            /* TGC_PCF_* */
    TGC_VAR ImagePath;            /* NT path */
    TGC_VAR CommandLine;
    TGC_VAR UserSid;              /* binary SID */
} TGC_PROCESS_CREATE;

typedef struct _TGC_PROCESS_EXIT {
    TGC_EVENT_HEADER H;
    INT32  ExitStatus;
    UINT32 Reserved;
    INT64  CreateTime;
} TGC_PROCESS_EXIT;

#define TGC_THF_REMOTE    0x1   /* creator process != owning process */
#define TGC_THF_INITIAL   0x2   /* first thread of the process       */

typedef struct _TGC_THREAD_EVENT {
    TGC_EVENT_HEADER H;           /* H.ProcessId = owning process, H.ThreadId = thread */
    UINT32 CreatorProcessId;
    UINT32 CreatorThreadId;
    UINT64 StartAddress;          /* Win32 start address; user-mode maps to module */
    UINT32 ThreadFlags;           /* TGC_THF_* */
    UINT32 Reserved;
} TGC_THREAD_EVENT;

typedef struct _TGC_IMAGE_LOAD {
    TGC_EVENT_HEADER H;           /* H.ProcessId = 0 for kernel drivers */
    UINT64  ImageBase;
    UINT64  ImageSize;
    UINT8   SignatureLevel;       /* SE_SIGNING_LEVEL_* */
    UINT8   SignatureType;        /* SE_IMAGE_SIGNATURE_TYPE */
    UINT8   SystemModeImage;
    UINT8   Reserved8;
    UINT32  Reserved;
    TGC_VAR ImagePath;
} TGC_IMAGE_LOAD;

#define TGC_OBJ_PROCESS 1
#define TGC_OBJ_THREAD  2
#define TGC_HOP_CREATE  1
#define TGC_HOP_DUP     2
#define TGC_HOP_TERMINATE   3     /* user-mode build: TerminateProcess (Kernel-Audit-API-Calls) */
#define TGC_HOP_SET_CONTEXT 4     /* user-mode build: SetThreadContext (thread hijacking)       */

/* HANDLE_OP.Api: where the record came from */
#define TGC_HAPI_OBCALLBACK     0 /* kernel driver ObRegisterCallbacks */
#define TGC_HAPI_OPENPROCESS    5 /* Kernel-Audit-API-Calls event ids */
#define TGC_HAPI_OPENTHREAD     6
#define TGC_HAPI_TERMINATE      2
#define TGC_HAPI_SETCONTEXT     4

typedef struct _TGC_HANDLE_OP {
    TGC_EVENT_HEADER H;           /* H.ProcessId = process opening the handle */
    UINT32 TargetProcessId;
    UINT32 TargetThreadId;        /* 0 for process objects */
    UINT32 ObjectKind;            /* TGC_OBJ_* */
    UINT32 Operation;             /* TGC_HOP_* */
    UINT32 OriginalDesiredAccess;
    UINT32 DesiredAccess;         /* after self-protection stripping */
    UINT32 DupSourceProcessId;
    UINT32 DupTargetProcessId;
    /* appended (user-mode build; 0 from the driver) */
    INT32  Status;                /* NTSTATUS of the open/terminate/set-context call */
    UINT32 Api;                   /* TGC_HAPI_* */
    TGC_VAR TargetImage;          /* user-mode build: image path of the target process (empty if gone) */
} TGC_HANDLE_OP;

typedef struct _TGC_FILE_CREATE {
    TGC_EVENT_HEADER H;
    UINT64  FileKey;              /* correlates with READ/WRITE/SETINFO/CLEANUP */
    UINT32  MajorFunction;        /* IRP_MJ_CREATE or IRP_MJ_CREATE_NAMED_PIPE */
    UINT32  DesiredAccess;
    UINT32  ShareAccess;
    UINT32  CreateOptions;        /* low 24 bits of Options */
    UINT32  CreateDisposition;    /* high 8 bits of Options */
    UINT32  FileAttributes;
    INT32   Status;
    UINT32  VolumeDeviceType;     /* FILE_DEVICE_DISK_FILE_SYSTEM, _NAMED_PIPE, _NETWORK_FILE_SYSTEM... */
    UINT64  Information;          /* FILE_CREATED / FILE_OPENED / FILE_OVERWRITTEN ... */
    TGC_VAR FileName;
} TGC_FILE_CREATE;

typedef struct _TGC_FILE_IO {
    TGC_EVENT_HEADER H;           /* TGC_EV_FILE_READ / TGC_EV_FILE_WRITE */
    UINT64  FileKey;
    INT64   Offset;               /* -1 / FILE_WRITE_TO_END_OF_FILE preserved raw */
    UINT32  RequestedLength;
    UINT32  TransferredLength;
    INT32   Status;
    UINT32  IrpFlags;
    TGC_VAR FileName;
    TGC_VAR Data;                 /* first N bytes actually read / to be written */
} TGC_FILE_IO;

typedef struct _TGC_FILE_SETINFO {
    TGC_EVENT_HEADER H;
    UINT64  FileKey;
    UINT32  InfoClass;            /* FILE_INFORMATION_CLASS */
    INT32   Status;
    TGC_VAR FileName;
    TGC_VAR TargetName;           /* rename / hardlink destination (normalized) */
    TGC_VAR RawInfo;              /* raw FILE_*_INFORMATION buffer (timestomping, delete, EOF...) */
} TGC_FILE_SETINFO;

typedef struct _TGC_FILE_CLEANUP {
    TGC_EVENT_HEADER H;
    UINT64  FileKey;
    UINT64  BytesRead;            /* aggregate over the handle's lifetime */
    UINT64  BytesWritten;
    UINT32  ReadOps;
    UINT32  WriteOps;
    UINT32  FileObjectFlags;      /* FO_* (FO_FILE_MODIFIED = 0x1000 ...) */
    UINT32  DeletePending;
    TGC_VAR FileName;
} TGC_FILE_CLEANUP;

typedef struct _TGC_FILE_SECTION {
    TGC_EVENT_HEADER H;
    UINT64  FileKey;
    UINT32  SyncType;             /* FS_FILTER_SECTION_SYNC_TYPE */
    UINT32  PageProtection;       /* PAGE_EXECUTE* => code mapping */
    TGC_VAR FileName;
} TGC_FILE_SECTION;

typedef struct _TGC_REGISTRY_EVENT {
    TGC_EVENT_HEADER H;
    UINT32  NotifyClass;          /* REG_NOTIFY_CLASS */
    INT32   Status;               /* valid for post-ops only */
    UINT32  ValueType;            /* REG_SZ ... */
    UINT32  DataLength;           /* original length (Data may be truncated) */
    TGC_VAR KeyPath;
    TGC_VAR ValueName;            /* or NewName / SourceFile depending on class */
    TGC_VAR Data;
} TGC_REGISTRY_EVENT;

typedef struct _TGC_NET_TUPLE {
    UINT16 AddressFamily;         /* 2 = AF_INET, 23 = AF_INET6 */
    UINT8  Protocol;              /* IPPROTO_* */
    UINT8  Direction;             /* 0 outbound, 1 inbound */
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT8  LocalAddress[16];
    UINT8  RemoteAddress[16];
} TGC_NET_TUPLE;
C_ASSERT(sizeof(TGC_NET_TUPLE) == 40);

#define TGC_NETK_CONNECT      1
#define TGC_NETK_ACCEPT       2
#define TGC_NETK_LISTEN       3
#define TGC_NETK_ESTABLISHED  4

typedef struct _TGC_NET_CONNECTION {
    TGC_EVENT_HEADER H;
    UINT32        Kind;           /* TGC_NETK_* */
    UINT32        Reserved;
    UINT64        FlowId;         /* non-zero only for ESTABLISHED with content capture */
    TGC_NET_TUPLE Tuple;
    TGC_VAR       AppPath;        /* WFP application id (NT path) */
    TGC_VAR       RemoteHost;     /* appended: name the remote address was resolved from (DNS answers seen) */
} TGC_NET_CONNECTION;

#define TGC_NETD_SEND 1
#define TGC_NETD_RECV 2

typedef struct _TGC_NET_DATA {
    TGC_EVENT_HEADER H;
    UINT64        FlowId;
    UINT64        StreamOffset;   /* byte offset of Data within this direction */
    UINT32        Direction;      /* TGC_NETD_* */
    UINT32        IndicatedLength;
    TGC_NET_TUPLE Tuple;
    TGC_VAR       Data;
} TGC_NET_DATA;

typedef struct _TGC_NET_FLOW_END {
    TGC_EVENT_HEADER H;
    UINT64        FlowId;
    UINT64        BytesSent;
    UINT64        BytesReceived;
    INT64         EstablishedTime;
    TGC_NET_TUPLE Tuple;
} TGC_NET_FLOW_END;

/* ---------------------------------------------------------------------------------
 * Service (user-mode) records
 * ------------------------------------------------------------------------------- */
#define TGC_SIG_UNSIGNED   0
#define TGC_SIG_VALID      1
#define TGC_SIG_INVALID    2
#define TGC_SIG_ERROR      3

#define TGC_SGF_MS_WINDOWS 0x1   /* signer chain is "Microsoft Windows" */
#define TGC_SGF_MICROSOFT  0x2   /* any Microsoft signer */
#define TGC_SGF_CATALOG    0x4   /* signature came from a catalog */

#define TGC_PEF_DOTNET       0x01
#define TGC_PEF_TLS          0x02
#define TGC_PEF_DLL          0x04
#define TGC_PEF_NO_IMPORTS   0x08
#define TGC_PEF_PACKER_NAME  0x10
#define TGC_PEF_OVERLAY      0x20
#define TGC_PEF_NOT_PE       0x40
#define TGC_PEF_PARSE_ERROR  0x80
#define TGC_PEF_HASH_PARTIAL 0x100

typedef struct _TGC_IMAGE_ANALYSIS {
    TGC_EVENT_HEADER H;           /* H.ProcessId = first process seen using the file */
    UINT32  SignatureStatus;      /* TGC_SIG_* */
    UINT32  SignerFlags;          /* TGC_SGF_* */
    UINT32  Machine;
    UINT32  Characteristics;
    UINT32  NumberOfSections;
    UINT32  RwxSections;
    UINT32  ImportCount;
    UINT32  SuspiciousCount;
    UINT32  MaxSectionEntropyX100;
    UINT32  PeFlags;              /* TGC_PEF_* */
    UINT32  TimeDateStamp;
    UINT32  Reserved;
    UINT64  FileSize;
    UINT8   Sha256[32];
    UINT8   ImpHash[16];          /* MD5, pefile-compatible except ordinals ("ord<N>") */
    TGC_VAR Path;
    TGC_VAR Signer;
    TGC_VAR SuspiciousApis;       /* "Category|dll!Function\n" ... */
    TGC_VAR AllImports;           /* "dll!Function\n" ... */
} TGC_IMAGE_ANALYSIS;

typedef enum _TGC_TIER {
    TGC_TIER_FULL     = 0,        /* all events + content */
    TGC_TIER_METADATA = 1,        /* all events, no content (read/write/net/registry data) */
    TGC_TIER_EXCLUDED = 2,        /* lifecycle events only (process/image) */
} TGC_TIER;

typedef struct _TGC_POLICY_DECISION {
    TGC_EVENT_HEADER H;           /* H.ProcessId = subject */
    UINT32  Tier;
    UINT32  Reserved;
    INT64   CreateTime;
    TGC_VAR Reason;
} TGC_POLICY_DECISION;

typedef struct _TGC_SNAP_PROCESS {
    TGC_EVENT_HEADER H;
    UINT32  ParentProcessId;
    UINT32  ThreadCount;
    INT64   CreateTime;
    UINT32  SessionId;
    UINT32  IntegrityRid;
    UINT32  IsElevated;
    UINT32  IsWow64;
    TGC_VAR ImagePath;            /* NT path (same form as the driver) */
    TGC_VAR CommandLine;
    TGC_VAR UserSid;
} TGC_SNAP_PROCESS;

typedef struct _TGC_SNAP_MODULE {
    TGC_EVENT_HEADER H;
    UINT64  Base;
    UINT64  Size;
    TGC_VAR Path;
} TGC_SNAP_MODULE;

typedef struct _TGC_SNAP_HANDLE {
    TGC_EVENT_HEADER H;           /* H.ProcessId = owner */
    UINT64  HandleValue;
    UINT64  ObjectAddress;        /* kernel object address: correlates shared objects */
    UINT32  GrantedAccess;
    UINT32  ObjectTypeIndex;
    UINT32  HandleAttributes;
    UINT32  FileType;             /* GetFileType() for File objects, else 0 */
    TGC_VAR TypeName;
    TGC_VAR ObjectName;
} TGC_SNAP_HANDLE;

typedef struct _TGC_SNAP_SOCKET {
    TGC_EVENT_HEADER H;
    UINT32        State;          /* MIB_TCP_STATE, 0 for UDP */
    UINT32        Reserved;
    TGC_NET_TUPLE Tuple;
} TGC_SNAP_SOCKET;

typedef struct _TGC_SNAP_MEMREGION {
    TGC_EVENT_HEADER H;
    UINT64  BaseAddress;
    UINT64  AllocationBase;
    UINT64  RegionSize;
    UINT32  Protect;
    UINT32  AllocationProtect;
    UINT32  Type;                 /* MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE */
    UINT32  State;
    TGC_VAR MappedFile;
    TGC_VAR Data;                 /* head of private/mapped executable regions */
} TGC_SNAP_MEMREGION;

typedef struct _TGC_ETW_EVENT {
    TGC_EVENT_HEADER H;           /* pid/tid/timestamp from the ETW header */
    GUID    ProviderId;
    UINT16  EventId;
    UINT8   Version;
    UINT8   Opcode;
    UINT8   Level;
    UINT8   Channel;
    UINT16  Task;
    UINT64  Keyword;
    TGC_VAR UserData;             /* raw payload; decode with the provider manifest */
} TGC_ETW_EVENT;

typedef struct _TGC_SENSOR_STATS {
    TGC_EVENT_HEADER H;
    UINT64 DriverEventsQueued;
    UINT64 DriverEventsDropped;
    UINT64 DriverBytesDropped;
    UINT64 DriverQueueBytes;
    UINT64 ServiceEventsForwarded;
    UINT64 PipeBatchesDropped;    /* summed over clients (slow consumer) */
    UINT32 PipeClients;
    UINT32 DriverConnected;
    /* ---- appended for the user-mode build (always present, 0 in the driver build) ---- */
    UINT32 SensorMode;            /* TGC_MODE_* */
    UINT32 EtwSessionRunning;     /* kernel ETW session alive at the last check */
    UINT64 EtwEventsProcessed;    /* kernel ETW events seen by the consumer */
    UINT64 EtwEventsLost;         /* EVENT_TRACE_PROPERTIES.EventsLost (session total) */
    UINT64 EtwBuffersLost;        /* RealTimeBuffersLost + LogBuffersLost */
    UINT64 EtwRecordsEmitted;     /* TGC records produced from kernel ETW */
    UINT64 EtwDecodeFailures;     /* events TDH could not decode (fields missing) */
    UINT64 EtwOpsWithoutStatus;   /* file ops whose OperationEnd never arrived */
    UINT64 EtwSessionRestarts;    /* session found stopped (tamper or crash) and restarted */
    /* ---- phase 2 (user-mode build) ---- */
    UINT64 ContentCaptured;       /* CONTENT records carrying bytes or a hash */
    UINT64 ContentUnavailable;    /* CONTENT records whose Result != OK/DUPLICATE */
    UINT64 ContentBytes;          /* bytes read back from disk for content */
    UINT64 ContentQueueDropped;   /* content requests dropped: queue full */
    UINT64 UsnRecords;
    UINT64 SpoolBytes;            /* encrypted spool currently on disk */
    UINT64 SpoolBatchesWritten;   /* batches spooled while no consumer was connected */
    UINT64 SpoolBatchesReplayed;
    UINT64 SpoolBytesDropped;     /* oldest spool segments deleted at the size cap */
    UINT64 PacketFrames;          /* frames seen by packet capture */
    UINT64 PacketPayloadBytes;    /* payload bytes emitted as CONTENT */
    UINT64 PacketUnattributed;    /* payload-carrying packets with no owning process found */
    UINT64 PacketEventsLost;      /* packet ETW session EventsLost + buffers lost */
    UINT32 PacketCaptureRunning;
    UINT32 Reserved2;
    /* ---- decoding and aggregation ---- */
    UINT64 EtwDecoded;            /* user ETW events turned into SCRIPT/DNS/TASK/HANDLE_OP records */
    UINT64 AggregatedSuppressed;  /* repeats folded into AGGREGATE records instead of sent one by one */
    UINT64 AggregateRecords;
} TGC_SENSOR_STATS;

/* ---- CONTENT: bytes for an earlier operation, captured after the fact (user-mode build) ----
 * File content is read back from disk (TGC_EVF_RECONSTRUCTED); packet payload comes from the
 * in-box NDIS packet capture (TGC_EVF_SRC_PACKET). RefSequence links file content to the
 * FILE_READ / FILE_CLEANUP record it belongs to; packets link through ObjectKey = FlowId. */
#define TGC_CM_READ_REREAD     1   /* the range a FILE_READ read, read again right after          */
#define TGC_CM_WRITE_AT_CLOSE  2   /* a range written through the handle, read at its last close  */
#define TGC_CM_FILE_HASH       3   /* SHA-256 of the whole modified file at close (no Data)        */
#define TGC_CM_PACKET_OUT      4
#define TGC_CM_PACKET_IN       5

#define TGC_CR_OK          0
#define TGC_CR_SHARING     1   /* another process holds the file without read sharing        */
#define TGC_CR_GONE        2   /* deleted or renamed before it could be read                 */
#define TGC_CR_BUDGET      3   /* over the content I/O budget: metadata only                 */
#define TGC_CR_ACCESS      4
#define TGC_CR_CHANGED     5   /* captured, but the file was modified after the operation    */
#define TGC_CR_TOO_LARGE   6   /* whole-file hash skipped: larger than the hash cap          */
#define TGC_CR_IO_ERROR    7
#define TGC_CR_DUPLICATE   8   /* same bytes captured earlier: Sha256 set, Data omitted      */
#define TGC_CR_NOT_LOCAL   9   /* cloud placeholder (e.g. OneDrive on-demand): not read, a read would download it */

typedef struct _TGC_CONTENT {
    TGC_EVENT_HEADER H;           /* pid/tid of the operation; packets: owning pid (0 = unknown) */
    UINT64  RefSequence;          /* Sequence of the metadata record (0 for packets)             */
    UINT64  ObjectKey;            /* FileKey (file object) or FlowId                             */
    INT64   Offset;               /* file offset, or byte offset within the flow direction       */
    UINT64  OpLength;             /* bytes the operation moved / payload length / file size      */
    UINT32  Method;               /* TGC_CM_* */
    UINT32  Result;               /* TGC_CR_* */
    INT64   LastWriteTime;        /* file LastWriteTime when captured (0 for packets)            */
    UINT8   Sha256[32];           /* of Data, or of the whole file for FILE_HASH; zero if unset  */
    TGC_NET_TUPLE Tuple;          /* packets only (local-perspective) */
    TGC_VAR Name;                 /* NT path (files) */
    TGC_VAR Data;
} TGC_CONTENT;

/* ---- USN journal: durable file-change history, survives sensor downtime ---- */
#define TGC_USNF_GAP      0x1     /* records were lost before this one (journal reset/wrapped) */
#define TGC_USNF_RESUMED  0x2     /* first record after resuming from saved state               */

typedef struct _TGC_USN_EVENT {
    TGC_EVENT_HEADER H;           /* pid 0; Timestamp = the journal record's time */
    UINT64  Usn;
    UINT64  FileReference;
    UINT64  ParentReference;
    UINT32  Reason;               /* USN_REASON_* (cumulative for the handle when it is a close record) */
    UINT32  SourceInfo;
    UINT32  FileAttributes;
    UINT32  Flags;                /* TGC_USNF_* */
    TGC_VAR Volume;               /* \\?\Volume{...}\ */
    TGC_VAR FileName;             /* name only; resolve the directory with ParentReference */
} TGC_USN_EVENT;

/* ---- SCRIPT: script content handed to the runtime / the antimalware scan interface ---- */
#define TGC_SCRIPT_POWERSHELL   1  /* Microsoft-Windows-PowerShell 4104 script block (may span parts) */
#define TGC_SCRIPT_AMSI         2  /* AMSI scan: the de-obfuscated content any AMSI host submitted   */

typedef struct _TGC_SCRIPT {
    TGC_EVENT_HEADER H;           /* the process running the script */
    UINT32  Source;               /* TGC_SCRIPT_* */
    UINT32  Part;                 /* PowerShell: MessageNumber (1-based) */
    UINT32  Parts;                /* PowerShell: MessageTotal */
    UINT32  ScanResult;           /* AMSI_RESULT: 0 clean, 1 not detected, >= 32768 detected */
    UINT32  ContentSize;          /* AMSI: bytes scanned */
    UINT32  OriginalSize;
    UINT32  Filtered;             /* AMSI: content was filtered before logging */
    UINT32  Reserved;
    TGC_VAR Id;                   /* PowerShell ScriptBlockId; AMSI app name */
    TGC_VAR Name;                 /* PowerShell script path; AMSI content name */
    TGC_VAR Text;                 /* PowerShell: UTF-16 text; AMSI: the scanned bytes as submitted */
} TGC_SCRIPT;

/* ---- DNS: a name lookup, by the process that asked (DNS-Client logs in the caller) ---- */
typedef struct _TGC_DNS {
    TGC_EVENT_HEADER H;           /* requesting process */
    UINT32  QueryType;            /* 1 A, 28 AAAA, 5 CNAME, 12 PTR, 65 HTTPS ... */
    INT32   Status;               /* 0 success, 9003 name does not exist, 1460 timeout, ... */
    UINT64  Options;
    TGC_VAR Name;
    TGC_VAR Results;              /* as reported: "type:  5 cname;::ffff:1.2.3.4;" */
} TGC_DNS;

/* ---- TASK: scheduled task registration and launches (persistence, lateral movement) ---- */
#define TGC_TASK_REGISTERED 1
#define TGC_TASK_UPDATED    2
#define TGC_TASK_DELETED    3
#define TGC_TASK_LAUNCHED   4     /* the task's process was created */

typedef struct _TGC_TASK {
    TGC_EVENT_HEADER H;           /* the Task Scheduler service */
    UINT32  Action;               /* TGC_TASK_* */
    UINT32  TaskProcessId;        /* LAUNCHED */
    TGC_VAR TaskName;
    TGC_VAR User;
    TGC_VAR Path;                 /* LAUNCHED: image */
} TGC_TASK;

/* ---- AGGREGATE: repeats of a read-type operation folded into one record per window ----
 * The first occurrence in each window is always sent in full; AGGREGATE counts the identical
 * ones after it, so the baseline keeps every distinct behaviour at a fraction of the volume. */
typedef struct _TGC_AGGREGATE {
    TGC_EVENT_HEADER H;           /* the process; Timestamp = end of the window */
    UINT32  RecordType;           /* TGC_EV_* of the records summarised */
    UINT32  Operation;            /* REGISTRY: NotifyClass; HANDLE_OP: Api; ETW: event id; DNS: query type */
    INT32   Status;
    UINT32  Count;                /* records NOT sent individually */
    INT64   FirstTime;            /* first / last suppressed occurrence */
    INT64   LastTime;
    INT64   WindowStart;
    GUID    Provider;             /* ETW records: provider; else zero */
    UINT32  Target;               /* HANDLE_OP: target pid */
    UINT32  Access;               /* HANDLE_OP: desired access */
    TGC_VAR Key;                  /* REGISTRY: key path; DNS: name */
    TGC_VAR Name;                 /* REGISTRY: value name */
} TGC_AGGREGATE;

#define TGC_MODE_DRIVER    0
#define TGC_MODE_USERMODE  1

/* Per-process statement of which sources actually work for that process, so a SIEM
 * baseline never mistakes "no data" for "no activity". Emitted once per process. */
#define TGC_COV_KERNEL_ETW     0x01   /* process/thread/image/file/registry/network metadata */
#define TGC_COV_FILE_CONTENT   0x02   /* file bytes read back from disk (FULL tier) */
#define TGC_COV_NET_CONTENT    0x04   /* packet payload attributed to the process (FULL tier) */
#define TGC_COV_INPROC         0x08   /* phase 3: tgcsensor.dll loaded */
#define TGC_COV_MEMSCAN        0x10   /* service can open the process for VM_READ */

#define TGC_INJ_NOT_AVAILABLE  0      /* in-process sensor not built yet */
#define TGC_INJ_INJECTED       1
#define TGC_INJ_NOT_ELIGIBLE   2      /* policy said no */
#define TGC_INJ_REFUSED        3      /* protected / CIG / failed */

#define TGC_MIT_CIG            0x1    /* Microsoft-signed-only image loads */
#define TGC_MIT_ACG            0x2    /* dynamic code prohibited */
#define TGC_PROTECTION_UNKNOWN 0xFFFFFFFFu

typedef struct _TGC_COVERAGE {
    TGC_EVENT_HEADER H;           /* H.ProcessId = subject */
    INT64   CreateTime;
    UINT64  ProcessStartKey;      /* 0 until the Kernel-Process provider is added */
    UINT32  Sources;              /* TGC_COV_* */
    UINT32  InjectState;          /* TGC_INJ_* */
    UINT32  InjectedAfterMs;
    UINT32  ProtectionLevel;      /* PROTECTION_LEVEL_* from GetProcessInformation, or UNKNOWN */
    UINT32  Mitigations;          /* TGC_MIT_* */
    UINT32  Existing;             /* 1 = already running when the sensor started (rundown) */
    TGC_VAR Notes;                /* why a source is missing */
} TGC_COVERAGE;

/* ---------------------------------------------------------------------------------
 * Driver <-> service commands (filter communication port)
 * ------------------------------------------------------------------------------- */
#define TGC_EN_PROCESS          0x00000001
#define TGC_EN_THREAD           0x00000002
#define TGC_EN_IMAGE            0x00000004
#define TGC_EN_HANDLE           0x00000008
#define TGC_EN_FILE             0x00000010
#define TGC_EN_FILE_PAGING_IO   0x00000020  /* memory-mapped I/O & cache flushes; very noisy */
#define TGC_EN_REGISTRY         0x00000040
#define TGC_EN_REGISTRY_READS   0x00000080  /* opens + value queries; very noisy */
#define TGC_EN_NETWORK          0x00000100
#define TGC_EN_NET_CONTENT      0x00000200
#define TGC_EN_SELF_PROTECT     0x00000400
#define TGC_EN_SAME_PROC_HANDLES 0x00000800
#define TGC_EN_ALL              0x00000FDF  /* everything except paging I/O & same-process handles */

typedef struct _TGC_CONFIG {
    UINT32 EnableMask;                  /* TGC_EN_* */
    UINT32 DefaultTier;                 /* TGC_TIER for processes the service hasn't classified */
    UINT32 FileReadCaptureBytes;
    UINT32 FileWriteCaptureBytes;
    UINT32 SetInfoCaptureBytes;
    UINT32 RegistryCaptureBytes;
    UINT32 NetCapturePerPacketBytes;
    UINT32 NetCapturePerFlowBytes;      /* per direction; after that only counters */
    UINT64 MaxQueueBytes;               /* non-paged pool budget for queued records */
} TGC_CONFIG;

typedef enum _TGC_COMMAND_CODE {
    TGC_CMD_GET_EVENTS         = 1,
    TGC_CMD_SET_CONFIG         = 2,
    TGC_CMD_SET_PROCESS_POLICY = 3,
} TGC_COMMAND_CODE;

typedef struct _TGC_COMMAND {
    UINT32 Command;
    UINT32 Reserved;
    union {
        struct { UINT32 TimeoutMs; UINT32 Reserved; } GetEvents;
        TGC_CONFIG Config;
        struct { UINT32 ProcessId; UINT32 Tier; INT64 CreateTime; } Policy;
    } u;
} TGC_COMMAND;

typedef struct _TGC_EVENTS_REPLY {
    UINT32 BytesReturned;        /* bytes of records following this header */
    UINT32 EventCount;
    UINT64 EventsQueuedTotal;
    UINT64 EventsDroppedTotal;
    UINT64 BytesDroppedTotal;
    UINT64 QueueBytesNow;
} TGC_EVENTS_REPLY;

typedef struct _TGC_CONNECT_CONTEXT {
    UINT32 Magic;                /* TGC_CONNECT_MAGIC */
    UINT32 Version;              /* TGC_PROTOCOL_VERSION */
} TGC_CONNECT_CONTEXT;

/* ---------------------------------------------------------------------------------
 * Service <-> consumer secure pipe
 *
 *  C->S  TGC_CLIENT_HELLO  (ephemeral ECDH P-256 public X||Y, nonce)
 *  S->C  TGC_SERVER_HELLO  (ephemeral ECDH public, nonce, ECDSA-P256 signature by the
 *                           service's persisted, non-exportable identity key over
 *                           SHA256(label || ClientHello || ServerHello-without-sig))
 *  keys  K_c2s = SHA256("TGC c2s" || Z || TH), K_s2c = SHA256("TGC s2c" || Z || TH)
 *  then  frames: [TGC_FRAME_HEADER][AES-256-GCM ciphertext][16-byte tag]
 *        AAD = frame header, nonce = dir(4) || seq(8). Seq must be strictly +1.
 * ------------------------------------------------------------------------------- */
typedef struct _TGC_CLIENT_HELLO {
    UINT32 Magic;
    UINT32 Version;
    UINT8  EphemeralPublic[64];
    UINT8  Nonce[32];
    UINT32 SubscribeMask;        /* reserved: per-client type filtering */
    UINT32 Reserved;
} TGC_CLIENT_HELLO;

typedef struct _TGC_SERVER_HELLO {
    UINT32 Magic;
    UINT32 Version;
    UINT8  EphemeralPublic[64];
    UINT8  Nonce[32];
    UINT8  Signature[64];        /* r||s (IEEE P1363) */
} TGC_SERVER_HELLO;

#define TGC_FRAME_EVENTS   1     /* payload = concatenated records */
#define TGC_FRAME_CONTROL  2
#define TGC_MAX_FRAME      (16u * 1024u * 1024u)

typedef struct _TGC_FRAME_HEADER {
    UINT32 CipherLength;
    UINT32 FrameType;
    UINT64 Sequence;
} TGC_FRAME_HEADER;

#pragma pack(pop)
