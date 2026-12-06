/* spoof_drv.c - manually-mapped kernel side of RRSpoof.
 *
 * Two jobs:
 *   - rewrite the serial/model/revision in IOCTL_STORAGE_QUERY_PROPERTY
 *     StorageDeviceProperty replies by hooking the disk driver's
 *     IRP_MJ_DEVICE_CONTROL dispatch and completing through a local routine;
 *   - patch the physical SMBIOS table in place, after locating it through
 *     ntoskrnl's WmipSMBiosTablePhysicalAddress/WmipSMBiosTableLength globals.
 *
 * Transport is the same pagefile-section channel the cheat driver uses: the
 * user side creates a named section, the worker maps it, serves one request per
 * timer tick and writes the reply back.  No thread starts in this image.
 *
 * Build: 3_src_driver/build_spoof.bat (cl /DRIVER, /NODEFAULTLIB).
 */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef unsigned short     wchar;
typedef long               ntstatus;

#define NT_SUCCESS(s) ((s) >= 0)
#define STATUS_SUCCESS                ((ntstatus)0)
#define STATUS_UNSUCCESSFUL           ((ntstatus)0xC0000001)
#define STATUS_INVALID_PARAMETER      ((ntstatus)0xC000000D)
#define STATUS_ACCESS_DENIED          ((ntstatus)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH   ((ntstatus)0xC0000024)
#define STATUS_INVALID_DEVICE_REQUEST ((ntstatus)0xC0000010)
#define STATUS_DELETE_PENDING         ((ntstatus)0xC0000056)
#define STATUS_NOT_FOUND              ((ntstatus)0xC0000225)
#define STATUS_OBJECT_NAME_NOT_FOUND  ((ntstatus)0xC0000034)
#define STATUS_PROCEDURE_NOT_FOUND    ((ntstatus)0xC000007A)
#define STATUS_INSUFFICIENT_RESOURCES ((ntstatus)0xC000009A)
#define STATUS_DEVICE_BUSY            ((ntstatus)0xC00000A1)

#define POOL_NX 0x200u
#define SECTION_VIEW_SIZE 0x40000u
#define IDLE_CLOSE_LOOPS 400u

ntstatus DriverEntry(void* driverObject, void* registryPath);
void* volatile _sp_reloc_anchor = (void*)&DriverEntry;

/* ntoskrnl exports this.  Calling it on our DRIVER_OBJECT makes the object
 * temporary and (via ObpDeleteNameCheck) unlinks the \Driver\<name> entry from
 * the object directory, so an anti-cheat enumerating that directory no longer
 * sees our service name even while the image is resident. */
void ObMakeTemporaryObject(void* object);

u64 __rdtsc(void);
#pragma intrinsic(__rdtsc)
u64 __readcr3(void);
#pragma intrinsic(__readcr3)
u64 __readcr4(void);
#pragma intrinsic(__readcr4)
void _ReadWriteBarrier(void);
#pragma intrinsic(_ReadWriteBarrier)

/* No per-load pool tag: the SMBIOS patch list is a static image buffer.  See
 * the note above g_patch_buf. */

#define WIRE_KEY       0x5A5A5A6Bu
#define REQ_ENC        (0x32505253u ^ WIRE_KEY)
#define REP_ENC        (0x32505252u ^ WIRE_KEY)
static u32 req_magic(void) { return REQ_ENC ^ WIRE_KEY; }
static u32 rep_magic(void) { return REP_ENC ^ WIRE_KEY; }

#define OFF_REQ  0x0000u
#define OFF_REP  0x0040u
#define OFF_GEN  0x0080u
#define OFF_DATA 0x1000u

#define OP_PING   0x00u
#define OP_SMBIOS 0x01u
#define OP_DISK   0x02u
#define OP_TPM    0x03u
#define OP_STAT   0x04u
#define OP_UNLOAD 0x05u
#define OP_DISK_RAM 0x06u
#define OP_STOP   0xFEu

/* Reported in REP.reserved on PING.  Defined once in the shared header so the
 * host build and this image cannot disagree; see spoof_proto.h. */
#include "../spoof_proto.h"
#define PROTO     SPOOF_WIRE_PROTO

#define ST_PING        0x50u
#define ST_SMBIOS_OK   0x60u
#define ST_SMBIOS_NOP  0x61u
#define ST_SMBIOS_MAP  0x62u
#define ST_SMBIOS_DRIFT 0x63u
#define ST_DISK_OK     0x70u
#define ST_DISK_NODRV  0x71u
#define ST_DISK_NOADM  0x72u
#define ST_DISK_RAM_OK 0x73u
#define ST_DISK_RAM_NONE 0x74u
#define ST_TPM_OK      0x80u
#define ST_TPM_NODRV   0x81u
#define ST_TPM_NOADM   0x82u
#define ST_UNLOAD_OK   0x90u
#define ST_UNLOAD_NODRV 0x91u
#define ST_UNLOAD_FAIL 0x92u
#define ST_UNLOAD_STUCK 0x93u
#define ST_UNLOAD_BUSY 0x94u
#define ST_BAD         0x52u

#define IOCTL_STORAGE_QUERY_PROPERTY 0x002D1400u
#define IOCTL_STORAGE_PROTOCOL_COMMAND 0x002D3140u
#define IOCTL_SMART_RCV_DRIVE_DATA 0x0007C088u
#define IOCTL_SCSI_PASS_THROUGH 0x0004D004u
#define IOCTL_SCSI_PASS_THROUGH_DIRECT 0x0004D008u
#define IOCTL_ATA_PASS_THROUGH 0x0004D024u
#define IOCTL_ATA_PASS_THROUGH_DIRECT 0x0004D028u
#define IOCTL_TPM_SUBMIT 0x0022C014u
#define IRP_MJ_DEVICE_CONTROL 0x0Eu

/* ---- minimal kernel types --------------------------------------------- */
typedef struct { u16 Length, MaximumLength; wchar* Buffer; } USTR;
typedef struct {
    u32 Length, Pad0; void* RootDirectory; USTR* ObjectName;
    u32 Attributes, Pad1; void *SecurityDescriptor, *SecurityQualityOfService;
} OBJ;
typedef struct {
    u32 TitleIndex, Type, DataLength;
    u8  Data[1];
} KVP;
typedef struct { u32 LowPart; long HighPart; } PA;
typedef struct { PA BaseAddress; long long NumberOfBytes; } PM_RANGE;

typedef struct { void* Flink; void* Blink; } LIST_LINKS;
typedef void (*WORKER_ROUTINE)(void*);
typedef struct { LIST_LINKS List; WORKER_ROUTINE WorkerRoutine; void* Parameter; } WORK_ITEM;

/* IRP / IO_STACK_LOCATION offsets for x64 (stable across Win10/Win11).
 * IO_STACK_LOCATION: Parameters at 0x08, CompletionRoutine 0x38, Context 0x40.
 * Parameters.DeviceIoControl: OutputBufferLength +0x00, InputBufferLength
 * +0x08 (ULONG_PTR), IoControlCode +0x10, Type3InputBuffer +0x18. */
#define IRP_SYSBUF   0x18
#define IRP_STATUS   0x30
#define IRP_INFO     0x38
#define IRP_USERBUF  0x70
#define IRP_CURSTK   0xB8
#define IRP_STACKCNT 0x42
#define IRP_CURLOC   0x43
#define IOS_PARAMS   0x08
#define IOS_CTLCODE  0x10   /* Parameters.DeviceIoControl.IoControlCode */
#define IOS_OUTLEN   0x00   /* Parameters.DeviceIoControl.OutputBufferLength */
#define IOS_INLEN    0x08   /* Parameters.DeviceIoControl.InputBufferLength  */
#define IOS_COMPL    0x38
#define IOS_COMPCTX  0x40
#define IOS_CONTROL  0x03
#define IOS_SIZE     0x48
#define DEV_DRVOBJ   0x08
#define DEV_REFCNT   0x04
#define DEV_ATTACHED 0x18
#define DEV_EXT      0x40
#define DRV_DEVLIST  0x08
#define DRV_FLAGS    0x10
#define DRV_START    0x18
#define DRV_SIZE     0x20
#define DRV_SECTION  0x28
#define DRV_MAJOR    0x70
#define DRV_UNLOAD   0x68
/* DRIVER_OBJECT.Flags bits, from the public wdm.h.  The previous values had
 * these two swapped: 0x1 is DRVO_UNLOAD_INVOKED, not the legacy flag, so the
 * driver told the I/O manager on every tick that an unload was already in
 * progress and NtUnloadDriver returned success without calling the routine. */
#define DRV_LEGACY    0x00000002u /* DRVO_LEGACY_DRIVER */
#define DRV_UNLOADING 0x00000001u /* DRVO_UNLOAD_INVOKED */

#pragma pack(push, 1)
typedef struct {
    u32 magic, seq, op, pid, a0, a1;
    u64 a, b;
} REQ;
typedef struct {
    u32 magic, seq;
    ntstatus status;
    u32 stage;
    u64 hits, blocks, physical;
    u32 length, reserved;
    u32 done;
} REP;

typedef struct {
    u32 offset, len;
    u8 old[64];
    u8 newb[64];
} PATCH;
typedef struct {
    u32 count, table_len;
    u64 expect0;
    u32 reserved[4];
} SMB_HDR;
typedef struct {
    u32 serial_len, model_len, rev_len;
    u8 old_serial[64], new_serial[64];
    u8 old_model[96], new_model[96];
    u8 old_rev[32], new_rev[32];
} RULE;
typedef struct {
    u32 count, enabled;
    u32 reserved[6];
} DISK_HDR;
typedef struct {
    u32 enabled, flags;
    u32 manufacturer;
    u32 vendor1, vendor2, vendor3, vendor4;
    u32 fw1, fw2;
    u32 ek_type, reserved0;
    u8  ek_modulus[256];
    u8  ek_ecc_x[32];
    u8  ek_ecc_y[32];
    u32 reserved[4];
} TPM_HDR;
#pragma pack(pop)

/* The SMBIOS patch list must not be a tagged pool allocation.  EAC's kernel
 * module audits SystemBigPoolInformation against the 46 Windows subsystem tags
 * and flags large allocations whose tag it does not recognise; a random
 * per-load tag is exactly that signature.  A static buffer lives in the image
 * (non-paged .data, since this driver has no PAGE section) and never appears in
 * the BigPool table. */
#define SMB_MAX_PATCH 192
static PATCH g_patch_buf[SMB_MAX_PATCH];

/* ---- imports ----------------------------------------------------------- */
__declspec(dllimport) ntstatus PsLookupProcessByProcessId(void* pid, void** out);
__declspec(dllimport) void*    PsReferencePrimaryToken(void* process);
__declspec(dllimport) void     PsDereferencePrimaryToken(void* token);
__declspec(dllimport) u8       SeTokenIsAdmin(void* token);
__declspec(dllimport) void     ObfDereferenceObject(void* obj);
__declspec(dllimport) void     ObfReferenceObject(void* obj);
__declspec(dllimport) void     ExFreePool(void* p);
__declspec(dllimport) ntstatus IoGetDeviceObjectPointer(USTR* name, u32 access,
                                                        void** file, void** dev);
__declspec(dllimport) void     IoDeleteDevice(void* dev);
__declspec(dllimport) ntstatus IoDeleteSymbolicLink(USTR* link);
/* Undocumented eight-argument form:
 *   (name, attributes, ACCESS_STATE*, desired_access, OBJECT_TYPE*,
 *    KPROCESSOR_MODE, parse_context, PVOID* object)
 * The disassembly of the export confirms byte-wise mode in stack slot 6. */
__declspec(dllimport) ntstatus ObReferenceObjectByName(USTR* name, u32 attrs,
                                                        void* access_state,
                                                        u32 desired_access,
                                                        void* type, u8 mode,
                                                        void* parse, void** out);
__declspec(dllimport) void*    ObGetObjectType(void* obj);
__declspec(dllimport) ntstatus ObReferenceObjectByPointer(void* obj, u32 access,
                                                           void* type, u8 mode);
__declspec(dllimport) ntstatus ZwUnloadDriver(USTR* path);
__declspec(dllimport) void*    MmGetSystemRoutineAddress(USTR* name);
__declspec(dllimport) void*    ExAllocatePoolWithTag(u32 type, u64 size, u32 tag);
__declspec(dllimport) ntstatus NtQuerySystemInformation(u32 cls, void* info,
                                                        u32 len, u32* ret);
__declspec(dllimport) void*    IoGetAttachedDeviceReference(void* dev);
__declspec(dllimport) void*    IoGetDeviceAttachmentBaseRef(void* dev);
__declspec(dllimport) void*    RtlPcToFileHeader(void* pc, void** base);
__declspec(dllimport) u64      RtlCompareMemory(const void* a, const void* b, u64 n);
__declspec(dllimport) void*    MmMapIoSpace(PA pa, u64 size, u32 protect);
__declspec(dllimport) void     MmUnmapIoSpace(void* base, u64 size);
__declspec(dllimport) PM_RANGE* MmGetPhysicalMemoryRanges(void);
__declspec(dllimport) u8       MmIsAddressValid(void* va);
/* Writable alias for a read-only page.  Building an MDL over the live buffer
 * and mapping it again yields a fresh writable system-PTE alias of the same
 * physical page, so the store never depends on the original PTE's RW bit and
 * never touches CR0 (whose write faults on this platform). */
__declspec(dllimport) void*    IoAllocateMdl(void* va, u32 len, u8 secondary,
                                             u8 charge_quota, void* irp);
__declspec(dllimport) void     MmBuildMdlForNonPagedPool(void* mdl);
__declspec(dllimport) void*    MmMapLockedPagesSpecifyCache(void* mdl, u32 access,
                                                            u32 cache,
                                                            void* requested,
                                                            u8 bugcheck,
                                                            u32 priority);
__declspec(dllimport) void     MmUnmapLockedPages(void* base, void* mdl);
__declspec(dllimport) void     IoFreeMdl(void* mdl);

/* Safe read of an arbitrary kernel virtual range.  Unlike a plain
 * dereference, MmCopyMemory returns an error instead of bugchecking when the
 * page is absent or the allocation is freed mid-scan (0x50 live-lock we hit
 * in the first pool sweep). */
typedef union { void* VirtualAddress; PA PhysicalAddress; } MM_COPY_ADDRESS;
#define MM_COPY_MEMORY_PHYSICAL 0x1u
#define MM_COPY_MEMORY_VIRTUAL 0x2u
__declspec(dllimport) ntstatus MmCopyMemory(void* target, MM_COPY_ADDRESS src,
                                            u64 len, u32 flags, u64* got);

__declspec(dllimport) ntstatus ZwOpenSection(void** handle, u32 access, OBJ* oa);
__declspec(dllimport) ntstatus ZwMapViewOfSection(void* section, void* process,
                                                  void** base, u64 zeroBits,
                                                  u64 commitSize, void* offset,
                                                  u64* viewSize, u32 inherit,
                                                  u32 allocType, u32 protect);
__declspec(dllimport) ntstatus ZwUnmapViewOfSection(void* process, void* base);
__declspec(dllimport) ntstatus ZwClose(void* handle);
__declspec(dllimport) ntstatus ZwOpenKey(void** handle, u32 access, OBJ* oa);
__declspec(dllimport) ntstatus ZwQueryValueKey(void* handle, USTR* name,
                                               u32 class, void* info, u32 len,
                                               u32* result);
__declspec(dllimport) ntstatus ZwSetValueKey(void* handle, USTR* name, u32 title,
                                             u32 type, void* data, u32 len);

__declspec(dllimport) void ExQueueWorkItem(void* item, u32 queueType);
__declspec(dllimport) void KeInitializeTimer(void* timer);
__declspec(dllimport) void KeInitializeDpc(void* dpc, void* routine, void* context);
__declspec(dllimport) u8   KeSetTimer(void* timer, u64 dueTime, void* dpc);
__declspec(dllimport) u8   KeCancelTimer(void* timer);
__declspec(dllimport) void KeFlushQueuedDpcs(void);
__declspec(dllimport) ntstatus KeDelayExecutionThread(u8 waitMode, u8 alertable,
                                                      long long* interval);

static void*    g_handle;
static void*    g_view;
static u32      g_gen;
static u32      g_last_seq;
static u32      g_idle;
static volatile long g_stop;
static WORK_ITEM g_work;
static __declspec(align(16)) u8 g_timer[0x100];
static __declspec(align(16)) u8 g_dpc[0x100];
static volatile long g_in_work;
static volatile long g_queued;

/* Set in DriverEntry; hide_self() runs from the first worker tick, after the
 * loader has finished the post-DriverEntry bookkeeping. */
static void*    g_driver_obj;
static volatile long g_hidden;
/* Negotiated by the loader through the service key.  Park mode keeps the
 * \Driver name and the service key so user mode can call NtUnloadDriver after
 * the persistent vectors are applied. */
static int      g_park;
static char     g_chan[34];
/* The service key path as DriverEntry received it.  Kept so the unload path can
 * leave its markers in the same key the loader will read them from. */
static wchar    g_svc_path[512];
static USTR     g_svc;
static int      g_mark_tick;

static void zero(void* p, u32 n) { u8* b = (u8*)p; while (n--) *b++ = 0; }
static void copy(void* d, const void* s, u32 n) {
    u8* dd = (u8*)d; const u8* ss = (const u8*)s;
    while (n--) *dd++ = *ss++;
}
static int eq(const void* a, const void* b, u32 n) {
    const u8* x = (const u8*)a; const u8* y = (const u8*)b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}
static void sleep_ms(long ms) {
    long long i = -10000LL * (long long)ms;
    KeDelayExecutionThread(0, 0, &i);
}
static u32 wlen(const wchar* s) { u32 n = 0; while (s[n]) ++n; return n; }
static void put_ascii(wchar* d, u32* p, const char* s) {
    while (*s) d[(*p)++] = (wchar)(u8)*s++;
}

/* ---- service-key parameters ------------------------------------------- */
/* DriverEntry receives the registry path of the service that NtLoadDriver just
 * created.  The loader puts Park/Chan there before the image starts, so no
 * global registry key or fixed section name is needed. */
/* Returns the number of bytes copied into out, 0 on failure.  REG_SZ and
 * REG_EXPAND_SZ data are UTF-16LE in the registry even though the loader writes
 * them with RegSetValueExA, so the caller that wants text has to decode it;
 * a raw byte copy would stop at the first zero byte and yield one character. */
static u32 read_service_value(USTR* path, const wchar* name, void* out,
                              u32 cap, u32* type) {
    OBJ oa;
    void* h = 0;
    USTR vn;
    u8 buf[512];
    u32 got = 0, n = 0;
    KVP* kv = (KVP*)buf;
    ntstatus st;
    if (!path || !path->Buffer || !name || !out || !cap) return 0;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = path;
    oa.Attributes = 0x40;               /* OBJ_CASE_INSENSITIVE */
    st = ZwOpenKey(&h, 0x20019u /* KEY_READ */, &oa);
    if (!NT_SUCCESS(st)) return 0;
    vn.Length = (u16)(wlen(name) * 2);
    vn.MaximumLength = vn.Length;
    vn.Buffer = (wchar*)name;
    st = ZwQueryValueKey(h, &vn, 2 /* KeyValuePartialInformation */, buf,
                         sizeof buf, &got);
    if (NT_SUCCESS(st) && got >= 8) {
        n = kv->DataLength;
        if (n > cap) n = cap;
        copy(out, kv->Data, n);
        if (type) *type = kv->Type;
    }
    ZwClose(h);
    return n;
}

static u32 read_service_dword(USTR* path, const wchar* name, u32 fallback) {
    u32 v = fallback, type = 0;
    if (read_service_value(path, name, &v, sizeof v, &type) == sizeof v &&
        type == 4 /* REG_DWORD */)
        return v;
    return fallback;
}

/* Decode a REG_SZ/REG_BINARY channel suffix into a plain ASCII name.  The
 * suffix alphabet is [A-Za-z0-9_], so anything else means the value is not
 * ours and the caller falls back to the build-time name. */
static int read_service_ascii(USTR* path, const wchar* name, char* out,
                              u32 cap) {
    u8 raw[96];
    u32 type = 0, n, i, o = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    n = read_service_value(path, name, raw, sizeof raw, &type);
    if (!n) return 0;
    if (type == 1 /* REG_SZ, UTF-16LE */) {
        for (i = 0; i + 1 < n; i += 2) {
            u32 wc = (u32)raw[i] | ((u32)raw[i + 1] << 8);
            if (!wc) break;
            if (wc > 126 || o + 1 >= cap) return 0;
            out[o++] = (char)wc;
        }
    } else if (type == 3 /* REG_BINARY, raw ANSI */) {
        for (i = 0; i < n && raw[i]; ++i) {
            if (raw[i] > 126 || o + 1 >= cap) return 0;
            out[o++] = (char)raw[i];
        }
    } else {
        return 0;
    }
    out[o] = 0;
    for (i = 0; i < o; ++i) {
        char ch = out[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_')) {
            out[i] = 0;
            break;
        }
    }
    return out[0] != 0;
}

/* Write one marker back into the service key.  `park` deletes the markers
 * before it calls NtUnloadDriver and reads them afterwards, so the presence of
 * a value is the event it reports on: DriverEntry ran with this key, the first
 * worker tick ran, the unload routine was entered and whether it returned.
 * Without the trail a park that returns STATUS_SUCCESS and leaves the image
 * mapped cannot be told apart from one the I/O manager never acted on. */
static void write_service_value(const wchar* name, u32 type, const void* data,
                                u32 len) {
    OBJ oa;
    void* h = 0;
    USTR vn;
    ntstatus st;
    if (!g_svc.Buffer || !name || !data || !len) return;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &g_svc;
    oa.Attributes = 0x40;               /* OBJ_CASE_INSENSITIVE */
    st = ZwOpenKey(&h, 0x20006u /* KEY_WRITE */, &oa);
    if (!NT_SUCCESS(st)) return;
    vn.Length = (u16)(wlen(name) * 2);
    vn.MaximumLength = vn.Length;
    vn.Buffer = (wchar*)name;
    (void)ZwSetValueKey(h, &vn, 0, type, (void*)data, len);
    ZwClose(h);
}
static void mark_dword(const wchar* name, u32 v) {
    write_service_value(name, 4 /* REG_DWORD */, &v, sizeof v);
}
static void mark_qword(const wchar* name, u64 v) {
    write_service_value(name, 11 /* REG_QWORD */, &v, sizeof v);
}

/* ---- channel ----------------------------------------------------------- */
static void decode_suffix(char* out) {
    /* "SpfChan_9C21" XOR 0xA7 */
    static const u8 e[] = {
        'S' ^ 0xA7, 'p' ^ 0xA7, 'f' ^ 0xA7, 'C' ^ 0xA7,
        'h' ^ 0xA7, 'a' ^ 0xA7, 'n' ^ 0xA7, '_' ^ 0xA7,
        '9' ^ 0xA7, 'C' ^ 0xA7, '2' ^ 0xA7, '1' ^ 0xA7
    };
    u32 i;
    for (i = 0; i < sizeof e; ++i) out[i] = (char)(e[i] ^ 0xA7);
    out[sizeof e] = 0;
}
static void build_name(wchar* dst, u32 session, const char* suffix) {
    u32 p = 0;
    if (!session) put_ascii(dst, &p, "\\BaseNamedObjects\\");
    else {
        char num[4]; int n = 0; u32 s = session;
        put_ascii(dst, &p, "\\Sessions\\");
        do { num[n++] = (char)('0' + (s % 10)); s /= 10; } while (s);
        while (n) dst[p++] = (wchar)num[--n];
        put_ascii(dst, &p, "\\BaseNamedObjects\\");
    }
    put_ascii(dst, &p, suffix);
    dst[p] = 0;
}
static int open_section(const wchar* name) {
    USTR us;
    OBJ oa;
    ntstatus st;
    u64 vs = SECTION_VIEW_SIZE;
    us.Length = (u16)(wlen(name) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (wchar*)name;
    zero(&oa, sizeof oa);
    oa.Length = sizeof oa;
    oa.ObjectName = &us;
    oa.Attributes = 0x40;
    st = ZwOpenSection(&g_handle, 0x7, &oa);
    if (!NT_SUCCESS(st)) { g_handle = 0; return 0; }
    st = ZwMapViewOfSection(g_handle, (void*)-1, &g_view, 0, 0, 0, &vs, 2, 0, 0x04);
    if (!NT_SUCCESS(st)) {
        ZwClose(g_handle);
        g_handle = 0; g_view = 0;
        return 0;
    }
    return 1;
}
static int channel_open(void) {
    wchar name[96]; char suffix[34]; u32 s;
    if (g_chan[0]) {
        u32 i;
        for (i = 0; i < sizeof g_chan && g_chan[i]; ++i) suffix[i] = g_chan[i];
        suffix[i] = 0;
    } else {
        decode_suffix(suffix);
    }
    for (s = 0; s < 16; ++s) {
        build_name(name, s, suffix);
        if (open_section(name)) return 1;
    }
    return 0;
}
static void channel_close(void) {
    if (g_view) { ZwUnmapViewOfSection((void*)-1, g_view); g_view = 0; }
    if (g_handle) { ZwClose(g_handle); g_handle = 0; }
}
static void* ch(u32 off) { return g_view ? (u8*)g_view + off : 0; }

static int caller_admin(u32 pid) {
    void* proc = 0;
    void* tok;
    int ok = 0;
    if (!pid) return 0;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((void*)(u64)pid, &proc))) return 0;
    tok = PsReferencePrimaryToken(proc);
    if (tok) {
        ok = SeTokenIsAdmin(tok) != 0;
        PsDereferencePrimaryToken(tok);
    }
    ObfDereferenceObject(proc);
    return ok;
}

/* ---- SMBIOS ------------------------------------------------------------ */
static void* ntos_base(void) {
    void* base = 0;
    if (RtlPcToFileHeader((void*)&MmMapIoSpace, &base) && base) return base;
    return 0;
}
static u32 pe_size(void* base) {
    u8* b = (u8*)base;
    u32 lf = *(u32*)(b + 0x3C);
    if (lf < 0x40 || lf > 0x1000) return 0;
    if (*(u32*)(b + lf) != 0x00004550u) return 0;
    return *(u32*)(b + lf + 0x18 + 0x38);
}
static u8* find_pat(u8* base, u32 size, const u8* pat, const u8* msk, u32 n) {
    u32 i, j;
    if (!base || size < n) return 0;
    for (i = 0; i + n <= size; ++i) {
        for (j = 0; j < n; ++j)
            if (msk[j] && base[i + j] != pat[j]) break;
        if (j == n) return base + i;
    }
    return 0;
}
typedef struct { u64 ptr; u32 len; } SMB_CAND;

/* The init path allocates a pool buffer and stores the *virtual* address in
 * the first global, so candidates are validated before any dereference.  Two
 * call sites match the load pair; only one owns the real globals, and a wrong
 * pick would read unrelated kernel data, so every candidate is checked. */
static int in_image(void* base, u32 size, u64 p) {
    u64 b = (u64)base;
    return p >= b && p + 4 <= b + size;
}
static u32 find_smbios(SMB_CAND* out, u32 max) {
    static const u8 p1[] = { 0x48,0x8B,0x0D,0,0,0,0,0x48,0x85,0xC9,0x74,0,0x8B,0x15 };
    static const u8 m1[] = { 1,1,1,0,0,0,0,1,1,1,1,0,1,1 };
    void* base = ntos_base();
    u32 size, off = 0, n = 0;
    if (!base || !max) return 0;
    size = pe_size(base);
    if (!size || size > 0x4000000u) return 0;
    while (off + sizeof p1 <= size && n < max) {
        u8* p = find_pat((u8*)base + off, size - off, p1, m1, sizeof p1);
        u64 t1, t2, v;
        u32 l, k, dup = 0;
        if (!p) break;
        off = (u32)(p - (u8*)base) + 1;
        t1 = (u64)(p + 7 + (long)(int)*(u32*)(p + 3));
        /* Same instruction triple loads the length global; deriving it here
         * removes the dependency on a separate call-site pattern that moved
         * between kernel builds. */
        t2 = (u64)(p + 18 + (long)(int)*(u32*)(p + 14));
        if (!in_image(base, size, t1) || !in_image(base, size, t2)) continue;
        v = *(u64*)t1;
        l = *(u32*)t2;
        if (!v || l < 16 || l > 0x200000u) continue;
        for (k = 0; k < n; ++k) if (out[k].ptr == v) dup = 1;
        if (!dup) { out[n].ptr = v; out[n].len = l; ++n; }
    }
    return n;
}
static int kv_span_ok(u64 a, u32 n) {
    return n && MmIsAddressValid((void*)a) &&
           MmIsAddressValid((void*)(a + n - 1));
}
/* The cached copy starts with a small header before the table; the exact
 * prefix size differs between builds, so probe the usual offsets and accept
 * the first one whose first eight bytes are the scanned table. */
static u8* resolve_cached(u64 p, u64 expect0, u32 tlen) {
    u32 k;
    for (k = 0; k <= 16; k += 4) {
        u64 a = p + k;
        if (!kv_span_ok(a, tlen)) continue;
        if (*(u64*)a == expect0) return (u8*)a;
    }
    return 0;
}
static u8* map_phys_span(u64 pa, u32 tlen, void** base, u64* blen) {
    u64 page = pa & ~0xFFFull;
    u32 off = (u32)(pa & 0xFFFull);
    u64 sz = (u64)off + tlen;
    void* m;
    if (sz < 8 || sz > 0x400000u) return 0;
    m = MmMapIoSpace(*(PA*)&page, sz, 0);
    if (!m) return 0;
    *base = m; *blen = sz;
    return (u8*)m + off;
}
static int phys_in_ram(u64 pa) {
    PM_RANGE* r = MmGetPhysicalMemoryRanges();
    PM_RANGE* it;
    int ok = 0;
    if (!r) return 0;
    for (it = r; it->NumberOfBytes; ++it) {
        u64 b = ((u64)it->BaseAddress.HighPart << 32) | it->BaseAddress.LowPart;
        u64 n = (u64)it->NumberOfBytes;
        if (pa >= b && pa + 8 <= b + n) { ok = 1; break; }
    }
    ExFreePool(r);
    return ok;
}
/* Fallback: scan ntoskrnl writable data for a PHYSICAL_ADDRESS whose mapped
 * first bytes equal the table header the user sent.  WmipSMBiosTableLength sits
 * near the address in the data section, so a nearby matching dword is used as
 * a cheap filter before any mapping.  The table may be unaligned and may live
 * in reserved firmware memory, so alignment and the RAM map are not required;
 * a length hint plus a low-address cap keeps the probes narrow. */
static int scan_phys_ptr(u64 expect0, u32 want_len, u64* out) {
    void* base = ntos_base();
    u32 size;
    u8* b = (u8*)base;
    u32 lf, opt, nsec, si;
    u8* sec;
    if (!base) return 0;
    size = pe_size(base);
    if (!size) return 0;
    lf = *(u32*)(b + 0x3C);
    opt = *(u16*)(b + lf + 0x14);
    nsec = *(u16*)(b + lf + 0x06);
    sec = b + lf + 0x18 + opt;
    for (si = 0; si < nsec && si < 16; ++si, sec += 0x28) {
        u32 va = *(u32*)(sec + 0x0C);
        u32 vs = *(u32*)(sec + 0x08);
        u32 ch = *(u32*)(sec + 0x24);
        u32 off;
        if (!(ch & 0x80000000u)) continue;         /* writable only */
        if (!vs || va + vs > size) continue;
        for (off = 0; off + 24 < vs; off += 8) {
            u64 v = *(u64*)(b + va + off);
            void* mbase = 0;
            u64 mlen = 0;
            u8* t;
            if (!v || v > 0x100000000ull) continue;   /* below 4 GB      */
            if (*(u32*)(b + va + off + 8) != want_len &&
                *(u32*)(b + va + off + 12) != want_len &&
                *(u32*)(b + va + off + 16) != want_len &&
                *(u32*)(b + va + off + 24) != want_len) continue;
            if (!phys_in_ram(v) && v >= 0x1000000ull) continue;
            t = map_phys_span(v, 8, &mbase, &mlen);
            if (t) {
                int hit = (*(u64*)t == expect0);
                MmUnmapIoSpace(mbase, mlen);
                if (hit) { *out = v; return 1; }
            }
        }
    }
    return 0;
}
#define SMB_MAX_CAND 6
static int smb_sum_ok(const u8* p, u32 n) {
    u32 i, s = 0;
    for (i = 0; i < n; ++i) s += p[i];
    return (s & 0xFFu) == 0;
}
/* The firmware table is announced by an entry point in the BIOS area or the
 * EBDA.  Reading it through the entry point reaches the same bytes a kernel
 * anti-cheat maps directly, independently of the WMI cache. */
static u8* scan_entry(u64 start, u32 span, u32 want_len, u64* pa) {
    void* base = 0;
    u64 bs = 0;
    u8* m;
    u32 off;
    u8* hit = 0;
    m = map_phys_span(start, span, &base, &bs);
    if (!m) return 0;
    for (off = 0; off + 0x20 <= span; off += 16) {
        u8* e = m + off;
        if (e[0] == '_' && e[1] == 'S' && e[2] == 'M' && e[3] == '3' &&
            e[4] == '_' && e[6] >= 0x18 && e[6] <= 0x40 &&
            smb_sum_ok(e, e[6])) {
            u32 l = *(u32*)(e + 0x0C);
            u64 a = *(u64*)(e + 0x10);
            if (l == want_len && a && a < 0x100000000000ull) {
                *pa = a; hit = e; break;
            }
        }
    }
    if (!hit) {
        for (off = 0; off + 0x20 <= span; off += 16) {
            u8* e = m + off;
            if (e[0] == '_' && e[1] == 'S' && e[2] == 'M' && e[3] == '_' &&
                e[5] >= 0x1E && e[5] <= 0x40 && smb_sum_ok(e, e[5]) &&
                e[0x10] == '_' && e[0x11] == 'D' && e[0x12] == 'M' &&
                e[0x13] == 'I' && e[0x14] == '_' &&
                smb_sum_ok(e + 0x10, 0x0F)) {
                u32 l = *(u32*)(e + 0x16);
                u32 a = *(u32*)(e + 0x1A);
                if (l == want_len && a) { *pa = a; hit = e; break; }
            }
        }
    }
    MmUnmapIoSpace(base, bs);
    return hit;
}
static int find_fw_table(u32 want_len, u64* pa) {
    if (scan_entry(0xF0000, 0x10000, want_len, pa)) return 1;
    if (scan_entry(0xE0000, 0x10000, want_len, pa)) return 1;
    if (scan_entry(0x9F000, 0x1000, want_len, pa)) return 1;
    return 0;
}
static u32 patch_table(u8* tab, u32 len, const PATCH* p, u32 n, u32* blocks) {
    u32 i, hits = 0;
    for (i = 0; i < n; ++i) {
        const PATCH* q = &p[i];
        if (!q->len || q->len > 64 || q->offset + q->len > len) { ++*blocks; continue; }
        /* Already at the requested value: satisfied, not drift.  This makes
         * apply/restore idempotent and lets a restore on a freshly booted
         * machine (table back to the firmware's own bytes) finish cleanly. */
        if (eq(tab + q->offset, q->newb, q->len)) { ++hits; continue; }
        if (!eq(tab + q->offset, q->old, q->len)) { ++*blocks; continue; }
        copy(tab + q->offset, q->newb, q->len);
        ++hits;
    }
    return hits;
}
static ntstatus do_smbios(const SMB_HDR* h, const PATCH* p, REP* r) {
    SMB_CAND cand[SMB_MAX_CAND];
    u32 nc, ci, len, hits = 0, blocks = 0, hh;
    u8* tab = 0;
    void* unmap = 0;
    u64 unmap_len = 0, phys = 0, fw_phys = 0;
    if (!h->count || h->count > 192) return STATUS_INVALID_PARAMETER;
    if (!h->expect0 || h->table_len < 16 || h->table_len > 0x200000u)
        return STATUS_INVALID_PARAMETER;
    len = h->table_len;

    /* Firmware copy first: every reader that maps the table (including a
     * kernel anti-cheat) sees the edit even before WMI is queried again. */
    if (find_fw_table(len, &fw_phys)) {
        u8* t = map_phys_span(fw_phys, len, &unmap, &unmap_len);
        if (t && *(u64*)t == h->expect0) {
            hits += patch_table(t, len, p, h->count, &blocks);
            phys = fw_phys;
        }
        if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
    }

    /* Kernel cache: the RSMB query handler copies this to user mode, so the
     * physical edit alone would leave GetSystemFirmwareTable/WMI unchanged. */
    nc = find_smbios(cand, SMB_MAX_CAND);
    for (ci = 0; ci < nc && !tab; ++ci) {
        if (cand[ci].ptr >= 0xFFFF800000000000ull) {
            /* Current kernels keep the firmware snapshot in nonpaged pool and
             * store its virtual address; the table follows a small header. */
            tab = resolve_cached(cand[ci].ptr, h->expect0, len);
        } else {
            u8* t = map_phys_span(cand[ci].ptr, len, &unmap, &unmap_len);
            if (t && *(u64*)t == h->expect0) tab = t;
            else if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
        }
        if (tab) phys = cand[ci].ptr;
    }
    if (!tab && scan_phys_ptr(h->expect0, len, &phys)) {
        u8* t = map_phys_span(phys, len, &unmap, &unmap_len);
        if (t && *(u64*)t == h->expect0) tab = t;
        else if (unmap) { MmUnmapIoSpace(unmap, unmap_len); unmap = 0; }
    }
    if (tab) hh = patch_table(tab, len, p, h->count, &blocks);
    else hh = 0;
    hits += hh;
    if (unmap) MmUnmapIoSpace(unmap, unmap_len);

    if (!hits && !blocks) { r->stage = ST_SMBIOS_NOP; return STATUS_NOT_FOUND; }
    if (!hits) { r->stage = ST_SMBIOS_DRIFT; return STATUS_UNSUCCESSFUL; }
    r->stage = ST_SMBIOS_OK;
    r->physical = phys ? phys : fw_phys;
    r->length = len;
    r->hits = hits;
    r->blocks = 0;                 /* already-patched aliases are not drift */
    return STATUS_SUCCESS;
}

/* ---- disk hook --------------------------------------------------------- */
/* One entry per driver object we hooked.  A machine with several physical
 * disks can put each one behind a different filter driver, so a single slot
 * would leave every disk but Harddisk0 with the real serial.  The dispatch is
 * installed on the driver object; the matching original is recovered from the
 * device object the I/O manager hands to the dispatch. */
#define DISK_MAX_HOOKS 8
typedef struct {
    void* file;     /* reference from IoGetDeviceObjectPointer            */
    void* dev;      /* named disk device (\Device\Harddisk N \DR0)        */
    void* top;      /* top-of-stack reference, when it differs from dev   */
    void* drv;      /* driver object carrying the hook                    */
    void* orig;     /* original IRP_MJ_DEVICE_CONTROL                     */
} DISK_HOOK;
static DISK_HOOK g_dhooks[DISK_MAX_HOOKS];
static u32      g_dhook_count;
static volatile long g_disk_hooked;
static volatile long g_disk_armed;
static u64      g_disk_hits;
static u64      g_disk_calls;   /* every IRP_MJ_DEVICE_CONTROL through the hook */
static u64      g_disk_query;   /* calls whose code is the property query     */
static u64      g_disk_patch;   /* strings actually replaced in a reply       */
static u64      g_disk_ok;      /* queries that returned success              */
static u64      g_disk_pend;    /* queries that returned STATUS_PENDING       */
static u64      g_disk_err;     /* queries that returned an error             */
static u64      g_disk_done;    /* reply rewrites run from the completion      */
static RULE     g_rules[16];
static RULE     g_ram_rules[16];
static u32      g_rule_count;

static ntstatus disk_control(void* dev, void* irp);
static ntstatus disk_done(void* dev, void* irp, void* ctx);
static void     patch_buf(u8* buf, u32 win);
static void     unhook_disk(void);

/* Original dispatch for the driver object that owns dev.  The hook is only
 * installed on driver objects recorded here, so a miss means the packet came
 * from a driver we never touched and must not be rewritten. */
static void* disk_orig_for(void* dev) {
    void* drv;
    u32 i;
    if (!dev) return 0;
    drv = *(void**)((u8*)dev + DEV_DRVOBJ);
    for (i = 0; i < g_dhook_count; ++i)
        if (g_dhooks[i].drv == drv) return g_dhooks[i].orig;
    return 0;
}

/* First query reply captured after arming, copied into the shared channel on
 * OP_STAT for the host-side 'dump' action.  Called from the completion routine
 * before the rewrite, so the blob shows what the storage stack actually
 * returned (old serial included).  It is recorded unconditionally: a null
 * buffer or a short window is exactly the information needed when the rewrite
 * does not fire. */
static u8  g_dump[256];
static u32 g_dump_n;
static u32 g_dump_sticky;

static void capture_dump(const u8* src, u32 hint, u32 prop, ntstatus st) {
    u32 n = 0, win = 0, i;
    if (g_dump_sticky) return;
    *(u32*)(g_dump + 0)  = 0x504D4444u;    /* 'DDMP' */
    *(u32*)(g_dump + 4)  = (u32)st;
    *(u32*)(g_dump + 8)  = hint;
    *(u32*)(g_dump + 12) = hint;           /* returned length is not readable
                                            * after completion; use the window */
    *(u32*)(g_dump + 16) = prop;                         /* request property */
    *(u32*)(g_dump + 20) = 0;              /* system buffer already released */
    *(u32*)(g_dump + 24) = (u32)(u64)src;
    if (src) {
        win = hint;
        if (win > 0x10000u) win = 0x10000u;
    }
    if (src && win >= 36) {
        *(u32*)(g_dump + 28) = *(u32*)(src + 4);     /* descriptor Size   */
        *(u32*)(g_dump + 32) = *(u32*)(src + 12);    /* VendorIdOffset    */
        *(u32*)(g_dump + 36) = *(u32*)(src + 16);    /* ProductIdOffset   */
        *(u32*)(g_dump + 40) = *(u32*)(src + 20);    /* RevisionOffset    */
        *(u32*)(g_dump + 44) = *(u32*)(src + 24);    /* SerialNumberOff   */
        n = win < 128 ? win : 128;
        for (i = 0; i < n; ++i) g_dump[64 + i] = src[i];
    }
    *(u32*)(g_dump + 48) = g_rule_count;
    *(u32*)(g_dump + 52) = n;
    *(u32*)(g_dump + 56) = (u32)g_disk_armed;
    *(u32*)(g_dump + 60) = (u32)g_disk_pend;
    g_dump_n = 64 + n;
    /* Prefer StorageDeviceProperty (prop 0); other property ids may overwrite
     * the blob until one of those arrives. */
    if (prop == 0) g_dump_sticky = 1;
}

/* Open \Device\Harddisk<N>\DR0, resolve the top of its attachment chain and
 * hook that driver object once.  A driver object shared by several disks is
 * recorded a single time, so the second disk just reuses the hook. */
static int install_one_disk(u32 index) {
    wchar name[64];
    USTR us;
    void* file = 0;
    void* dev = 0;
    void* top = 0;
    void* drv;
    void** slots;
    u32 p = 0, i;
    ntstatus st;
    char num[4];
    int n = 0;
    u32 s = index;

    put_ascii(name, &p, "\\Device\\Harddisk");
    do { num[n++] = (char)('0' + (s % 10)); s /= 10; } while (s);
    while (n) name[p++] = (wchar)num[--n];
    put_ascii(name, &p, "\\DR0");
    name[p] = 0;

    us.Length = (u16)(wlen(name) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = name;
    st = IoGetDeviceObjectPointer(&us, 0x80, &file, &dev);
    if (!NT_SUCCESS(st) || !dev) {
        if (file) ObfDereferenceObject(file);
        return 0;
    }
    /* The I/O manager delivers the IRP for \\.\PhysicalDriveN to the topmost
     * device in the attachment chain.  partmgr and vendor filter drivers
     * attach above disk.sys's FDO, so hooking the named object's driver
     * (disk.sys) never sees a single query.  Resolve the top of the chain and
     * hook that driver object instead. */
    top = IoGetAttachedDeviceReference(dev);
    if (!top) top = dev;
    drv = *(void**)((u8*)top + DEV_DRVOBJ);
    if (!drv) {
        if (top != dev) ObfDereferenceObject(top);
        ObfDereferenceObject(file);
        return 0;
    }
    for (i = 0; i < g_dhook_count; ++i) {
        if (g_dhooks[i].drv == drv) {           /* already hooked            */
            if (top != dev) ObfDereferenceObject(top);
            ObfDereferenceObject(file);
            return 1;
        }
    }
    slots = (void**)((u8*)drv + DRV_MAJOR);
    if (slots[IRP_MJ_DEVICE_CONTROL] == (void*)disk_control) {
        if (top != dev) ObfDereferenceObject(top);
        ObfDereferenceObject(file);
        return 1;
    }
    if (!slots[IRP_MJ_DEVICE_CONTROL] || g_dhook_count >= DISK_MAX_HOOKS) {
        if (top != dev) ObfDereferenceObject(top);
        ObfDereferenceObject(file);
        return 0;
    }
    g_dhooks[g_dhook_count].file = file;
    g_dhooks[g_dhook_count].dev = dev;
    g_dhooks[g_dhook_count].top = (top != dev) ? top : 0;
    g_dhooks[g_dhook_count].drv = drv;
    g_dhooks[g_dhook_count].orig = slots[IRP_MJ_DEVICE_CONTROL];
    ++g_dhook_count;
    slots[IRP_MJ_DEVICE_CONTROL] = (void*)disk_control;
    return 1;
}

static int install_disk_hook(void) {
    u32 i, ok = 0;
    if (g_disk_hooked) return 1;
    for (i = 0; i < 16; ++i) ok += (u32)install_one_disk(i);
    if (!ok) return 0;
    g_disk_hooked = 1;
    return 1;
}

/* An IRP passes this dispatch once per partmgr device it traverses (volume
 * filter, partition filter, disk filter), because the hook lives on the driver
 * object.  Only the first call, made with the stack location the I/O manager
 * created for the top of the chain, may plant a completion routine.  Planting
 * one at every level stacked the same routine in three frames; the lower copy
 * ran during partmgr's synchronous forward, completed the packet early and
 * partmgr completed it again: bugcheck 0x44.
 *
 * The topmost frame is valid for both reply shapes:
 *   - synchronous: the routine runs on partmgr's unwind, before the I/O
 *     manager copies the system buffer into the caller's buffer;
 *   - asynchronous: partmgr returns STATUS_PENDING and the routine runs when
 *     the packet finally completes.
 * The routine never touches IRP ownership, it only rewrites the reply.  As a
 * belt-and-braces measure the caller's buffer is also rewritten after a
 * synchronous return, using values saved before the call: the IRP may already
 * be freed at that point, so it must not be dereferenced again. */
static ntstatus disk_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = disk_orig_for(dev);
    u8* out = 0;                /* caller's output buffer, saved up front  */
    u32 outlen = 0;
    u32 prop = 0xFFFFFFFFu;
    int target = 0, top = 0;
    ntstatus st;
    if (!orig) return STATUS_UNSUCCESSFUL;
    ++g_disk_calls;
    if (cur && g_disk_armed == 1) {
        u32 code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
        if (code == IOCTL_STORAGE_QUERY_PROPERTY) {
            u8* ib = *(u8**)((u8*)irp + IRP_SYSBUF);
            u32 inlen = *(u32*)(cur + IOS_PARAMS + IOS_INLEN);
            ++g_disk_query;
            outlen = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
            if (ib && inlen >= 4) prop = *(u32*)ib;  /* STORAGE_PROPERTY_ID */
            out = *(u8**)((u8*)irp + IRP_USERBUF);
            /* Kernel-issued queries carry a kernel address or no buffer. */
            if (out && (u64)out >= 0x0000800000000000ull) out = 0;
            target = 1;
            /* IopAllocateIrpEx starts CurrentLocation at StackCount + 1 and
             * every driver hop decrements both, so the topmost dispatch sees
             * the two values equal. */
            top = (*(u8*)((u8*)irp + IRP_CURLOC) ==
                   *(u8*)((u8*)irp + IRP_STACKCNT));
        }
    }
    if (target && top) {
        /* wdm.h: SL_INVOKE_ON_CANCEL 0x20, ON_SUCCESS 0x40, ON_ERROR 0x80, so
         * 0xE0 asks to be called in every case.  Control is overwritten, not
         * OR'd, so no stale flag survives.  Context carries OutputBufferLength
         * and the property id.  The routine never completes the IRP. */
        *(void**)(cur + IOS_COMPL) = (void*)disk_done;
        *(void**)(cur + IOS_COMPCTX) =
            (void*)((u64)outlen | ((u64)prop << 32));
        *(u8*)(cur + IOS_CONTROL) = 0xE0;
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    if (!target || !top) return st;
    if (st == (ntstatus)0x103 /* STATUS_PENDING */) {
        /* The completion routine owns the reply now.  Do not touch any IRP
         * field: on another CPU it may already be completing. */
        ++g_disk_pend;
        return st;
    }
    if (NT_SUCCESS(st) || st == (ntstatus)0x80000005) ++g_disk_ok;
    else ++g_disk_err;
    if (out && outlen >= 36 && outlen <= 0x10000u) patch_buf(out, outlen);
    return st;
}

static u32 find_replace(u8* buf, u32 size, const u8* old, u32 n, const u8* newb) {
    u32 i = 0, hits = 0;
    if (!n || n > size) return 0;
    while (i + n <= size) {
        if (eq(buf + i, old, n)) {
            copy(buf + i, newb, n);
            ++hits;
            i += n;
        } else {
            ++i;
        }
    }
    return hits;
}

static void patch_buf(u8* buf, u32 win) {
    u32 size, poff, roff, soff, i;
    if (!buf || win < 36 || win > 0x10000u) return;

    /* Fast path when the reply really is a STORAGE_DEVICE_DESCRIPTOR: Size at
     * 4; VendorIdOffset 12, ProductIdOffset 16, ProductRevisionOffset 20,
     * SerialNumberOffset 24.  Offsets are checked with subtraction. */
    size = *(u32*)(buf + 4);
    if (size >= 36 && size <= win) {
        poff = *(u32*)(buf + 16);
        roff = *(u32*)(buf + 20);
        soff = *(u32*)(buf + 24);
        for (i = 0; i < g_rule_count; ++i) {
            RULE* r = &g_rules[i];
            if (r->serial_len && soff < size &&
                r->serial_len <= size - soff &&
                eq(buf + soff, r->old_serial, r->serial_len)) {
                copy(buf + soff, r->new_serial, r->serial_len);
                ++g_disk_hits;
                ++g_disk_patch;
            }
            if (r->model_len && poff < size &&
                r->model_len <= size - poff &&
                eq(buf + poff, r->old_model, r->model_len)) {
                copy(buf + poff, r->new_model, r->model_len);
                ++g_disk_hits;
                ++g_disk_patch;
            }
            if (r->rev_len && roff < size &&
                r->rev_len <= size - roff &&
                eq(buf + roff, r->old_rev, r->rev_len)) {
                copy(buf + roff, r->new_rev, r->rev_len);
                ++g_disk_hits;
                ++g_disk_patch;
            }
        }
    }

    /* Exact same-length search over the whole bounded window.  This does not
     * depend on any header layout, so it works when the offsets are zero or the
     * reply is not the plain descriptor.  Where the pass above already wrote,
     * the old bytes are gone, so nothing is counted twice. */
    for (i = 0; i < g_rule_count; ++i) {
        RULE* r = &g_rules[i];
        u32 h = 0;
        if (r->serial_len)
            h += find_replace(buf, win, r->old_serial, r->serial_len,
                              r->new_serial);
        if (r->model_len)
            h += find_replace(buf, win, r->old_model, r->model_len,
                              r->new_model);
        if (r->rev_len)
            h += find_replace(buf, win, r->old_rev, r->rev_len,
                              r->new_rev);
        g_disk_hits += h;
        g_disk_patch += h;
    }
}

/* Runs on the I/O manager's unwind, still inside IoCompleteRequest, so the
 * system buffer holds the reply and has not been handed to the caller yet.
 * Only one instance is ever installed per IRP, in the topmost stack location.
 * The routine must not complete the IRP: returning STATUS_SUCCESS hands it
 * back to the I/O manager, which finishes the job exactly once. */
static ntstatus disk_done(void* dev, void* irp, void* ctx) {
    u64 v = (u64)ctx;
    u32 hint = (u32)v;              /* OutputBufferLength from dispatch      */
    u32 prop = (u32)(v >> 32);      /* STORAGE_PROPERTY_ID from the request  */
    u8* buf;
    u32 info;
    ntstatus st;
    (void)dev;
    ++g_disk_done;
    if (g_disk_armed != 1) return STATUS_SUCCESS;
    st = *(ntstatus*)((u8*)irp + IRP_STATUS);
    if (st < 0 && st != (ntstatus)0x80000005 /* STATUS_BUFFER_OVERFLOW */)
        return STATUS_SUCCESS;
    buf = *(u8**)((u8*)irp + IRP_SYSBUF);
    info = *(u32*)((u8*)irp + IRP_INFO);
    if (!buf) return STATUS_SUCCESS;
    /* ctx is trusted only if it still carries the window we stored; a driver
     * in between may reuse its frame's Context, so fall back to the returned
     * length and refuse anything that is not a plausible descriptor window. */
    if (hint < 36 || hint > 0x10000u) hint = info;
    if (hint < 36 || hint > 0x10000u) return STATUS_SUCCESS;
    if (info && info < hint) hint = info;
    capture_dump(buf, hint, prop, st);   /* before the rewrite */
    patch_buf(buf, hint);
    return STATUS_SUCCESS;
}

static void unhook_disk(void) {
    u32 i;
    g_disk_armed = 0;
    g_rule_count = 0;
    for (i = 0; i < g_dhook_count; ++i) {
        void* drv = g_dhooks[i].drv;
        if (drv) {
            void** slot = &((void**)((u8*)drv + DRV_MAJOR))[IRP_MJ_DEVICE_CONTROL];
            /* Only put the real dispatch back if our hook is still the one
             * installed.  A newer driver instance may have chained over us;
             * restoring in that case would delete its hook and leave the
             * stale layer underneath. */
            if (*slot == (void*)disk_control) *slot = g_dhooks[i].orig;
        }
        if (g_dhooks[i].file) ObfDereferenceObject(g_dhooks[i].file);
        if (g_dhooks[i].top) ObfDereferenceObject(g_dhooks[i].top);
    }
    zero(g_dhooks, sizeof g_dhooks);
    g_dhook_count = 0;
    g_disk_hooked = 0;
}

/* ---- persistent disk identity (RAM patch) ------------------------------ */
/* Park mode unloads this image, so the IRP hook above cannot survive into the
 * game session.  The strings EAC reads are not produced by classpnp on every
 * call, though: the storage stack keeps cached copies inside pool memory
 * (classpnp's device descriptor, storport's RAID unit extension, the miniport
 * inquiry/identify buffers, and whatever else points at them).  Patch those
 * copies in place before park.  They are ordinary pool memory, so the edit
 * outlives the unload and no image remains for an anti-cheat to name.
 *
 * Enumeration is deliberately redundant: the device-object chain is walked
 * from every \Device\HarddiskN\DR0, each device extension and the pool buffers
 * it points at are scanned, and SystemBigPoolInformation supplies allocations
 * that are not reachable from the chain.  The replacement only fires on an
 * exact, token-bounded ASCII/UTF-16 run of the recorded original, so a random
 * binary field is not touched. */
#define RAM_PAGE        0x1000u
#define RAM_EXT_WINDOW  0x10000u
#define RAM_PTR_WINDOW  0x2000u
#define RAM_BUF_WINDOW  0x8000u
#define RAM_RANGE_CAP   0x4000000u
#define RAM_MAX_TARGETS 512u
#define RAM_MAX_PAIRS   96u
#define RAM_MAX_SEEN    640u
#define RAM_MIN_LEN     6u
#define RAM_POOL_MIN    0x40u
#define RAM_POOL_MAX_ALLOC 0x40000u
#define RAM_POOL_BUDGET 0x10000000u
#define RAM_TAG         0x64535252u     /* 'RRdS' */

typedef struct {
    u32 len;                /* bytes, both encodings                       */
    u8  wide;               /* 1: oldb/newb are UTF-16LE                    */
    u8  oldb[192];
    u8  newb[192];
} RAM_PAIR;

typedef struct {
    RAM_PAIR pairs[RAM_MAX_PAIRS];
    u32 npairs;
    u32 maxlen;
    u32 target;
    u64  hits;
    u64  bytes;
    u64  ro_skip;
    u64  ro_write;
    u64  seen[RAM_MAX_SEEN];
    u32 nseen;
} RAM_SCAN;

static RAM_SCAN g_ram;

/* One page plus enough look-ahead to catch a string that straddles a page
 * boundary.  The private copy is the only thing the matcher reads, so the live
 * range is touched solely through ram_safe_read/ram_write_ok below. */
static u8 g_ram_page[RAM_PAGE + 0x400];

static u32 ram_safe_read(void* dst, u64 src, u32 n) {
    MM_COPY_ADDRESS a;
    u64 got = 0;
    if (!dst || !n) return 0;
    a.VirtualAddress = (void*)src;
    if (!NT_SUCCESS(MmCopyMemory(dst, a, n, MM_COPY_MEMORY_VIRTUAL, &got)))
        return (u32)got;
    return (u32)got;
}

static int ram_kva(u64 p) {
    return p >= 0xFFFF800000000000ull && p < 0xFFFFFFFFFFFFFFFFull;
}
static int ram_alnum(u32 c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

/* Token boundaries keep a short replacement (a firmware revision, say) from
 * landing inside an unrelated alphanumeric field in the same buffer. */
static int ram_bounded(const u8* p, u32 pos, u32 n, u32 span, int wide) {
    if (wide) {
        if (pos >= 2) {
            u16 c = *(const u16*)(p - 2);
            if (!(c >> 8) && ram_alnum(c & 0xFF)) return 0;
        }
        if (pos + n + 2 <= span) {
            u16 c = *(const u16*)(p + n);
            if (!(c >> 8) && ram_alnum(c & 0xFF)) return 0;
        }
        return 1;
    }
    if (pos > 0 && ram_alnum(p[-1])) return 0;
    if (pos + n < span && ram_alnum(p[n])) return 0;
    return 1;
}

/* MmCopyMemory reads through a read-only PTE without complaint, but a plain
 * store to the same page raises bugcheck 0xBE (attempted write to read-only
 * memory) before any SEH handler can run.  The storage stack keeps some of its
 * copies in read-only pages (mapped views, image data), so the shadow write
 * must ask the hardware first.  Walk the live page tables through CR3 and
 * report the leaf state: 2 when present and writable, 1 when present but
 * read-only, 0 when not present or the walk failed.  Every frame read here was
 * reached through a present parent entry, so the physical read cannot touch an
 * invalid page. */
static int ram_pte_state(u64 va, int* large) {
    u64 cr3, table, entry;
    u32 levels = 4, shift = 39, i;
    MM_COPY_ADDRESS a;
    u64 got;
    if (large) *large = 0;
    if (!ram_kva(va)) return 0;
    cr3 = __readcr3() & 0x000FFFFFFFFFF000ull;
    /* CR4.LA57 selects five-level paging; the walk then starts at bit 48. */
    if (__readcr4() & (1ull << 12)) { levels = 5; shift = 48; }
    table = cr3;
    for (i = 0; i < levels; ++i) {
        u64 at = table + (u64)((va >> shift) & 0x1FF) * 8;
        got = 0;
        a.PhysicalAddress.LowPart = (u32)at;
        a.PhysicalAddress.HighPart = (long)(at >> 32);
        if (!NT_SUCCESS(MmCopyMemory(&entry, a, 8, MM_COPY_MEMORY_PHYSICAL,
                                     &got)) || got != 8)
            return 0;
        if (!(entry & 1)) return 0;              /* not present / transition */
        if (i + 1 == levels) return (entry & 2) ? 2 : 1;
        if (entry & 0x80) {                      /* 1G/2M leaf */
            if (large) *large = 1;
            return (entry & 2) ? 2 : 1;
        }
        table = entry & 0x000FFFFFFFFFF000ull;
        shift -= 9;
    }
    return 0;
}

/* Return the store decision for a live range: RAM_W_OK when both ends are
 * writable, RAM_W_RO when present but read-only, RAM_W_BAD when unmapped.  The
 * snapshot proved the range readable a moment ago; a freed large-page
 * allocation can still lose its mapping between the copy and the store, and a
 * direct write to an unmapped page is a bugcheck.  *large is set when either
 * end sits in a 1G/2M page: an MDL built over such a range would resolve the
 * wrong frame, so the caller leaves it alone. */
#define RAM_W_BAD 0
#define RAM_W_RO  1
#define RAM_W_OK  2
static int ram_write_state(u8* p, u32 n, int* large) {
    u8 tmp[1];
    u64 got = 0;
    MM_COPY_ADDRESS a;
    int s1, s2, l1 = 0, l2 = 0;
    if (large) *large = 0;
    if (!p || !n) return RAM_W_BAD;
    a.VirtualAddress = p;
    if (!NT_SUCCESS(MmCopyMemory(tmp, a, 1, MM_COPY_MEMORY_VIRTUAL, &got)) ||
        got != 1)
        return RAM_W_BAD;
    a.VirtualAddress = p + n - 1;
    got = 0;
    if (!NT_SUCCESS(MmCopyMemory(tmp, a, 1, MM_COPY_MEMORY_VIRTUAL, &got)) ||
        got != 1)
        return RAM_W_BAD;
    s1 = ram_pte_state((u64)p, &l1);
    s2 = ram_pte_state((u64)(p + n - 1), &l2);
    if (!s1 || !s2) return RAM_W_BAD;
    if (large) *large = (l1 || l2);
    return (s1 == 2 && s2 == 2) ? RAM_W_OK : RAM_W_RO;
}

/* A present read-only page below the kernel image has no file backing: it is a
 * pool or system-PTE page the storage stack mapped read-only (an MDL view, a
 * cached inquiry buffer).  Toggling CR0.WP used to make such a page writable,
 * but that write faults on this platform, so map the same physical page through
 * an MDL and write the writable alias instead: the store updates the shared
 * page, so the storage stack's own view sees the new bytes - this is exactly
 * the copy that survives park, when the IRP hook is unloaded.  Pages at or
 * above the image base are loaded-module mappings; writing those would dirty
 * the mapped file, so they are refused.  Every failure path returns 0 (the
 * caller counts a skip), so a page that cannot be aliased never bugchecks. */
#define RAM_IMAGE_BASE 0xFFFFF80000000000ull
#define RAM_KERNEL_MODE 0u
#define RAM_MM_CACHED   1u
#define RAM_PAGE_PRIO   0x10u
static int ram_force_write(u8* dst, const u8* src, u32 n) {
    void* mdl;
    u8* map;
    if (!dst || !src || !n || (u64)dst + n > RAM_IMAGE_BASE) return 0;
    mdl = IoAllocateMdl(dst, n, 0, 0, 0);
    if (!mdl) return 0;
    MmBuildMdlForNonPagedPool(mdl);
    map = (u8*)MmMapLockedPagesSpecifyCache(mdl, RAM_KERNEL_MODE, RAM_MM_CACHED,
                                            0, 0, RAM_PAGE_PRIO);
    if (!map) {
        IoFreeMdl(mdl);
        return 0;
    }
    /* The alias must describe the same physical page before we trust it with a
     * store; a wrong frame from an unexpected mapping would otherwise corrupt
     * unrelated memory. */
    if (RtlCompareMemory(map, dst, n) != n) {
        MmUnmapLockedPages(map, mdl);
        IoFreeMdl(mdl);
        return 0;
    }
    copy(map, src, n);
    MmUnmapLockedPages(map, mdl);
    IoFreeMdl(mdl);
    return 1;
}

/* Match against the private snapshot and mirror each replacement into the
 * live page.  Only the mirror is re-checked: the matcher never dereferences
 * candidate memory. */
static u32 ram_replace(RAM_SCAN* s, u8* snap, u8* live, u32 span,
                       const RAM_PAIR* q) {
    u32 pos = 0, hits = 0;
    u32 step = q->wide ? 2 : 1;
    if (!snap || span < q->len + 2) return 0;
    while (pos + q->len + step <= span) {
        u8* p = snap + pos;
        if (p[0] == q->oldb[0] && (!q->wide || p[1] == 0) &&
            RtlCompareMemory(p, q->oldb, q->len) == q->len &&
            ram_bounded(p, pos, q->len, span, q->wide)) {
            copy(p, q->newb, q->len);
            if (live) {
                int large = 0;
                int st = ram_write_state(live + pos, q->len, &large);
                if (st == RAM_W_OK) {
                    copy(live + pos, q->newb, q->len);
                    ++hits;
                } else if (st == RAM_W_RO && !large &&
                           ram_force_write(live + pos, q->newb, q->len)) {
                    ++hits;
                    ++s->ro_write;
                } else {
                    ++s->ro_skip;
                }
            }
            pos += q->len;
        } else {
            pos += step;
        }
    }
    return hits;
}

/* Scan one range in page-sized chunks, aligned to real page boundaries so a
 * chunk can never read past a page that was not part of the copy.  A chunk
 * that ends on a boundary carries a short look-ahead into the next page so a
 * string that straddles the boundary is still found. */
static void ram_range(RAM_SCAN* s, u8* base, u32 size) {
    u64 cur, end;
    if (!base || !size) return;
    if (size > RAM_RANGE_CAP) size = RAM_RANGE_CAP;
    ++s->target;
    cur = (u64)base;
    end = cur + size;
    while (cur < end) {
        u64 page_end = (cur & ~(u64)(RAM_PAGE - 1)) + RAM_PAGE;
        u64 stop = page_end < end ? page_end : end;
        u32 span = (u32)(stop - cur);
        u32 look = 0, got, i;
        if (s->maxlen > 1 && page_end < end) {
            u64 avail = end - page_end;
            look = s->maxlen - 1;
            if ((u64)look > avail) look = (u32)avail;
        }
        got = ram_safe_read(g_ram_page, cur, span + look);
        if (got) {
            s->bytes += span;
            for (i = 0; i < s->npairs; ++i)
                s->hits += ram_replace(s, g_ram_page, (u8*)cur, got,
                                       &s->pairs[i]);
        }
        cur = stop;
    }
}

static void ram_pair_add(RAM_SCAN* s, const u8* oldb, const u8* newb,
                         u32 n, int wide) {
    RAM_PAIR* p;
    u32 i;
    if (!n || n < RAM_MIN_LEN || s->npairs >= RAM_MAX_PAIRS) return;
    p = &s->pairs[s->npairs++];
    p->wide = (u8)(wide ? 1 : 0);
    if (wide) {
        if (n * 2 > sizeof p->oldb) { --s->npairs; return; }
        p->len = n * 2;
        for (i = 0; i < n; ++i) {
            p->oldb[i * 2] = oldb[i];
            p->oldb[i * 2 + 1] = 0;
            p->newb[i * 2] = newb[i];
            p->newb[i * 2 + 1] = 0;
        }
    } else {
        if (n > sizeof p->oldb) { --s->npairs; return; }
        p->len = n;
        copy(p->oldb, oldb, n);
        copy(p->newb, newb, n);
    }
    if (p->len > s->maxlen) s->maxlen = p->len;
}

/* Follow pool pointers found in the first RAM_PTR_WINDOW bytes of a buffer and
 * scan the targets too.  This reaches the descriptor/NVMe buffers that the
 * extension only references. */
static void ram_tree(RAM_SCAN* s, u64 addr, u32 size, u32 depth) {
    u32 i, follow;
    if (!addr || !size || depth > 3 || s->target >= RAM_MAX_TARGETS) return;
    for (i = 0; i < s->nseen; ++i) {
        u64 d = addr > s->seen[i] ? addr - s->seen[i] : s->seen[i] - addr;
        if (d < 0x40) return;
    }
    if (s->nseen < RAM_MAX_SEEN) s->seen[s->nseen++] = addr;
    ram_range(s, (u8*)addr, size);
    /* The first-level target is a device extension: the miniport's identify
     * buffer pointer can sit anywhere in it, not just in the first two pages,
     * so follow pointers across the whole window there.  Deeper targets are
     * ordinary buffers, where the first pages are enough and unlimited
     * following would multiply the walk. */
    follow = (depth == 0 && size > RAM_PTR_WINDOW) ? size : RAM_PTR_WINDOW;
    if (follow > size) follow = size;
    for (i = 0; i + 8 <= follow; i += 8) {
        u64 q = 0;
        if (s->target >= RAM_MAX_TARGETS) break;
        if (ram_safe_read(&q, addr + i, 8) != 8) break;
        if (!ram_kva(q) || (q & 7)) continue;
        if (q >= addr && q < addr + 0x2000) continue;
        ram_tree(s, q, RAM_BUF_WINDOW, depth + 1);
    }
}

/* Every device object above the storage PDO (partmgr, disk/classpnp and any
 * vendor filter) keeps its extension in pool; walk up from each named disk. */
static void ram_storage_stack(RAM_SCAN* s) {
    u32 idx;
    for (idx = 0; idx < 16 && s->target < RAM_MAX_TARGETS; ++idx) {
        wchar name[64];
        USTR us;
        void* file = 0;
        void* dev = 0;
        void* cur;
        u32 p = 0, n = 0, guard;
        char num[4];
        u32 v = idx;

        put_ascii(name, &p, "\\Device\\Harddisk");
        do { num[n++] = (char)('0' + (v % 10)); v /= 10; } while (v);
        while (n) name[p++] = (wchar)num[--n];
        put_ascii(name, &p, "\\DR0");
        name[p] = 0;

        us.Length = (u16)(wlen(name) * 2);
        us.MaximumLength = us.Length;
        us.Buffer = name;
        if (!NT_SUCCESS(IoGetDeviceObjectPointer(&us, 0x80, &file, &dev)) ||
            !dev) {
            if (file) ObfDereferenceObject(file);
            continue;
        }
        /* The inquiry/identify cache that classpnp rebuilds the live descriptor
         * from lives in the miniport unit extension attached *below* the disk
         * FDO.  AttachedDevice only walks up into partmgr and the volume, so
         * reach the attachment base first and scan its extension with highest
         * priority; otherwise the FDO's many pointer fields can exhaust the
         * target budget before the cache below is ever touched. */
        {
            void* base = IoGetDeviceAttachmentBaseRef(dev);
            if (base) {
                void* bext = *(void**)((u8*)base + DEV_EXT);
                if (bext) ram_tree(s, (u64)bext, RAM_EXT_WINDOW, 0);
                ObfDereferenceObject(base);
            }
        }
        cur = dev;
        for (guard = 0; cur && guard < 16; ++guard) {
            void* ext = *(void**)((u8*)cur + DEV_EXT);
            if (ext) ram_tree(s, (u64)ext, RAM_EXT_WINDOW, 0);
            cur = *(void**)((u8*)cur + DEV_ATTACHED);
        }
        if (file) ObfDereferenceObject(file);
    }
}

/* Big-pool allocations that the device chain does not reach.  The table is
 * parsed defensively: the entry array is 8-byte aligned in current builds but
 * the count is only trusted when the first address looks like a page-aligned
 * kernel pointer. */
typedef struct { u64 addr; u64 size; u32 tag; u32 pad; } BIGPOOL_ENT;

static void ram_big_pool(RAM_SCAN* s) {
    u32 cap = 1u << 20, tries, need = 0;
    u8* buf = 0;
    ntstatus st = 0;
    for (tries = 0; tries < 4; ++tries) {
        if (buf) ExFreePool(buf);
        buf = (u8*)ExAllocatePoolWithTag(0, cap, RAM_TAG);
        if (!buf) buf = (u8*)ExAllocatePoolWithTag(1, cap, RAM_TAG);
        if (!buf) return;
        need = 0;
        st = NtQuerySystemInformation(0x42 /* SystemBigPoolInformation */,
                                      buf, cap, &need);
        if (st != (ntstatus)0xC0000004) break;
        if (need <= cap) cap = cap * 2;
        else cap = need + 0x10000u;
        if (cap > 0x4000000u) cap = 0x4000000u;
    }
    if (buf && NT_SUCCESS(st)) {
        u32 count = *(u32*)buf;
        u32 i, max, hdr = 8;
        BIGPOOL_ENT* e = (BIGPOOL_ENT*)(buf + hdr);
        if (!count || !ram_kva(e->addr) || (e->addr & 0xFFF)) {
            hdr = 4;
            e = (BIGPOOL_ENT*)(buf + hdr);
        }
        max = cap > hdr ? (cap - hdr) / (u32)sizeof(BIGPOOL_ENT) : 0;
        if (!count || count > max) count = max;
        if (!count || !ram_kva(e->addr) || (e->addr & 0xFFF)) count = 0;
        if (count > 200000u) count = 200000u;
        for (i = 0; i < count; ++i) {
            u64 a = e[i].addr & ~0xFFFull;
            u64 z = e[i].size;
            if (!ram_kva(a) || z < RAM_POOL_MIN || z > RAM_POOL_MAX_ALLOC)
                continue;
            if (a >= (u64)buf && a < (u64)buf + cap) continue;
            if (s->bytes >= RAM_POOL_BUDGET) break;
            ram_range(s, (u8*)a, (u32)z);
        }
    }
    if (buf) ExFreePool(buf);
}

/* ATA IDENTIFY DEVICE stores text fields as 16-bit big-endian words, so in
 * little-endian memory every character pair is swapped ("98TB" -> "89BT").
 * The miniport's cached identify buffer therefore holds the serial/model/fw in
 * that form, while classpnp's normalized descriptor is plain ASCII.  Adding the
 * swapped pair lets the sweep reach the actual source the port re-reads after
 * park, not just the classpnp copy that the live IOCTL never consults. */
static void ram_pair_add_swapped(RAM_SCAN* s, const u8* oldb, const u8* newb,
                                 u32 n) {
    u8 o[192], w[192];
    u32 i;
    if (!n || n > sizeof o) return;
    for (i = 0; i + 1 < n; i += 2) {
        o[i] = oldb[i + 1];
        o[i + 1] = oldb[i];
        w[i] = newb[i + 1];
        w[i + 1] = newb[i];
    }
    if (n & 1) {
        o[n - 1] = oldb[n - 1];
        w[n - 1] = newb[n - 1];
    }
    ram_pair_add(s, o, w, n, 0);
}

static ntstatus do_disk_ram(const RULE* rules, u32 n, REP* r) {
    u32 i;
    zero(&g_ram, sizeof g_ram);
    for (i = 0; i < n; ++i) {
        const RULE* x = &rules[i];
        ram_pair_add(&g_ram, x->old_serial, x->new_serial, x->serial_len, 0);
        ram_pair_add(&g_ram, x->old_serial, x->new_serial, x->serial_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_serial, x->new_serial,
                             x->serial_len);
        ram_pair_add(&g_ram, x->old_model, x->new_model, x->model_len, 0);
        ram_pair_add(&g_ram, x->old_model, x->new_model, x->model_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_model, x->new_model, x->model_len);
        ram_pair_add(&g_ram, x->old_rev, x->new_rev, x->rev_len, 0);
        ram_pair_add(&g_ram, x->old_rev, x->new_rev, x->rev_len, 1);
        ram_pair_add_swapped(&g_ram, x->old_rev, x->new_rev, x->rev_len);
    }
    if (!g_ram.npairs) {
        r->stage = ST_DISK_RAM_NONE;
        return STATUS_INVALID_PARAMETER;
    }
    ram_storage_stack(&g_ram);
    ram_big_pool(&g_ram);
    r->hits = g_ram.hits;
    r->blocks = g_ram.target;
    r->physical = g_ram.bytes;
    r->length = g_ram.npairs;
    r->reserved = g_ram.ro_skip > 0xFFFFFFFFull
                      ? 0xFFFFFFFFu : (u32)g_ram.ro_skip;
    r->done = g_ram.ro_write > 0xFFFFFFFFull
                      ? 0xFFFFFFFFu : (u32)g_ram.ro_write;
    if (!g_ram.target) {
        r->stage = ST_DISK_RAM_NONE;
        return STATUS_NOT_FOUND;
    }
    r->stage = ST_DISK_RAM_OK;
    return STATUS_SUCCESS;
}

/* ---- TPM hook ---------------------------------------------------------- */
/* tbs.dll submits the caller's TPM2 command buffer verbatim through
 * IOCTL 0x22C014 (METHOD_BUFFERED) and receives the TPM2 response in the same
 * system buffer.  The hook rewrites two reply shapes:
 *
 *   0x17A TPM2_GetCapability - the TPML_TAGGED_TPM_PROPERTY list, so the
 *          manufacturer, vendor strings and firmware versions differ;
 *   0x173 TPM2_ReadPublic    - the endorsement key's public area, plus the
 *          Name/qualifiedName that are a hash of it;
 *   0x14E TPM2_NV_Read       - the EK certificate indices, answered as
 *          TPM_RC_HANDLE so no genuine cert contradicts the fake EK.
 *
 * Only the persistent EK handles are touched, so EAC's own loaded keys and the
 * platform quote key keep working. */

static void*    g_tpm_file;
static void*    g_tpm_dev;
static void*    g_tpm_orig;
static volatile long g_tpm_hooked;
static volatile long g_tpm_armed;
static u64      g_tpm_hits;
static TPM_HDR  g_tpm;

long _InterlockedCompareExchange(volatile long* dest, long exch, long comp);
long _InterlockedExchange(volatile long* dest, long value);
#pragma intrinsic(_InterlockedCompareExchange, _InterlockedExchange)

typedef struct { void* out; u32 cmd, handle, outmax, cap; } TPM_CTX;
static TPM_CTX g_tctx[8];
static volatile long g_tctx_busy[8];

static TPM_CTX* tctx_claim(void) {
    u32 i;
    for (i = 0; i < 8; ++i)
        if (_InterlockedCompareExchange(&g_tctx_busy[i], 1, 0) == 0)
            return &g_tctx[i];
    return 0;
}
static void tctx_release(TPM_CTX* c) {
    u32 i = (u32)(c - g_tctx);
    c->out = 0;
    _InterlockedExchange(&g_tctx_busy[i], 0);
}

static ntstatus tpm_control(void* dev, void* irp);

static int install_tpm_hook(void) {
    USTR name;
    static const wchar devname[] = L"\\??\\TPM";
    void* dev = 0;
    void* drv;
    void** slots;
    ntstatus st;
    if (g_tpm_hooked) return 1;
    name.Length = (u16)(wlen(devname) * 2);
    name.MaximumLength = name.Length;
    name.Buffer = (wchar*)devname;
    st = IoGetDeviceObjectPointer(&name, 0x80, &g_tpm_file, &dev);
    if (!NT_SUCCESS(st) || !dev) { g_tpm_file = 0; return 0; }
    drv = *(void**)((u8*)dev + DEV_DRVOBJ);
    if (!drv) { ObfDereferenceObject(g_tpm_file); g_tpm_file = 0; return 0; }
    slots = (void**)((u8*)drv + DRV_MAJOR);
    g_tpm_orig = slots[IRP_MJ_DEVICE_CONTROL];
    if (!g_tpm_orig) { ObfDereferenceObject(g_tpm_file); g_tpm_file = 0; return 0; }
    g_tpm_dev = dev;
    slots[IRP_MJ_DEVICE_CONTROL] = (void*)tpm_control;
    g_tpm_hooked = 1;
    return 1;
}

static void unhook_tpm(void) {
    g_tpm_armed = 0;
    if (g_tpm_hooked && g_tpm_dev) {
        void* drv = *(void**)((u8*)g_tpm_dev + DEV_DRVOBJ);
        if (drv) {
            void** slot = &((void**)((u8*)drv + DRV_MAJOR))[IRP_MJ_DEVICE_CONTROL];
            if (*slot == (void*)tpm_control) *slot = g_tpm_orig;
        }
    }
    if (g_tpm_file) ObfDereferenceObject(g_tpm_file);
    g_tpm_file = 0;
    g_tpm_dev = 0;
    g_tpm_orig = 0;
    g_tpm_hooked = 0;
}

static u16 be16(const u8* p) { return (u16)(((u16)p[0] << 8) | p[1]); }
static u32 be32(const u8* p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}
static void put_be32(u8* p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16);
    p[2] = (u8)(v >> 8);  p[3] = (u8)v;
}

/* ---- SHA-256 (Name = Hash(publicArea)) --------------------------------- */
typedef struct { u32 h[8]; u8 buf[64]; u32 n; u64 total; } SHA_CTX;
static const u32 K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static u32 ror32(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }
static void sha_block(SHA_CTX* c, const u8* p) {
    u32 w[64], i, a, b, d, e, f, g, hh, cc;
    for (i = 0; i < 16; ++i) w[i] = be32(p + i * 4);
    for (i = 16; i < 64; ++i) {
        u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; hh = c->h[7];
    for (i = 0; i < 64; ++i) {
        u32 S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = hh + S1 + ch + K256[i] + w[i];
        u32 S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        u32 maj = (a & b) ^ (a & cc) ^ (b & cc);
        u32 t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
    c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += hh;
}
static void sha_update(SHA_CTX* c, const u8* p, u32 n) {
    c->total += n;
    while (n) {
        u32 take = 64 - c->n;
        if (take > n) take = n;
        copy(c->buf + c->n, p, take);
        c->n += take; p += take; n -= take;
        if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
    }
}
static void sha_final(SHA_CTX* c, u8 out[32]) {
    u64 bits = c->total * 8;
    u8 pad = 0x80, z = 0, lb[8];
    u32 i;
    sha_update(c, &pad, 1);
    while (c->n != 56) sha_update(c, &z, 1);
    for (i = 0; i < 8; ++i) lb[i] = (u8)(bits >> (56 - 8 * i));
    sha_update(c, lb, 8);
    for (i = 0; i < 8; ++i) put_be32(out + i * 4, c->h[i]);
}
static void sha256(const u8* p, u32 n, u8 out[32]) {
    SHA_CTX c;
    c.h[0] = 0x6a09e667u; c.h[1] = 0xbb67ae85u;
    c.h[2] = 0x3c6ef372u; c.h[3] = 0xa54ff53au;
    c.h[4] = 0x510e527fu; c.h[5] = 0x9b05688cu;
    c.h[6] = 0x1f83d9abu; c.h[7] = 0x5be0cd19u;
    c.n = 0; c.total = 0;
    sha_update(&c, p, n);
    sha_final(&c, out);
}

/* ---- response rewriting ------------------------------------------------ */
static u32 resp_off(const u8* buf, u32 outlen) {
    u32 k;
    if (!buf || outlen < 10) return 0xFFFFFFFFu;
    for (k = 0; k + 10 <= outlen && k <= 64; ++k) {
        if (buf[k] == 0x80 && (buf[k + 1] == 0x01 || buf[k + 1] == 0x02)) {
            u32 sz = be32(buf + k + 2);
            if (sz >= 10 && sz <= outlen - k) return k;
        }
    }
    return 0xFFFFFFFFu;
}

static u32 patch_caps(const TPM_HDR* t, u8* p, u32 left) {
    u32 count, i, n = 0;
    if (left < 5) return 0;
    ++p; --left;                        /* moreData */
    count = be32(p); p += 4; left -= 4;
    if (count > 64) return 0;
    for (i = 0; i < count && left >= 8; ++i, p += 8, left -= 8) {
        u32 prop = be32(p), v;
        switch (prop) {
        case 0x00000105u: v = t->manufacturer; break;
        case 0x00000106u: v = t->vendor1; break;
        case 0x00000107u: v = t->vendor2; break;
        case 0x00000108u: v = t->vendor3; break;
        case 0x00000109u: v = t->vendor4; break;
        case 0x0000010Bu: v = t->fw1; break;
        case 0x0000010Cu: v = t->fw2; break;
        default: continue;
        }
        /* zero means "leave this property exactly as the hardware reported
         * it", so a vector can rotate one field without touching the rest. */
        if (!v) continue;
        put_be32(p + 4, v);
        ++n;
    }
    return n;
}

static u32 patch_public(const TPM_HDR* t, u32 handle, u8* b, u32 avail) {
    u32 plen, pol, uo, navail, nlen;
    u8 dig[32], qd[32], tmp[36];
    u8* area;
    if (handle != 0x81010001u && handle != 0x81010002u && handle != 0x81010003u)
        return 0;
    if (avail < 4) return 0;
    plen = be16(b);
    if (plen < 10 || 2 + plen > avail) return 0;
    area = b + 2;
    if (be16(area) == 0x0001u && (t->ek_type & 1)) {
        pol = be16(area + 8);
        uo = 10 + pol + 16;              /* TPMS_RSA_PARMS is 16 bytes */
        if (uo + 258 > plen) return 0;
        if (be16(area + uo) != 256) return 0;
        copy(area + uo + 2, t->ek_modulus, 256);
    } else if (be16(area) == 0x0023u && (t->ek_type & 2)) {
        pol = be16(area + 8);
        uo = 10 + pol + 16;              /* TPMS_ECC_PARMS is 16 bytes */
        if (uo + 68 > plen) return 0;
        if (be16(area + uo) != 32 || be16(area + uo + 34) != 32) return 0;
        copy(area + uo + 2, t->ek_ecc_x, 32);
        copy(area + uo + 36, t->ek_ecc_y, 32);
    } else {
        return 0;
    }
    sha256(area, plen, dig);
    navail = avail - 2 - plen;
    if (navail < 2) return 1;
    {
        u8* nm = area + plen;
        nlen = be16(nm);
        if (nlen == 32 && navail >= 34) copy(nm + 2, dig, 32);
        {
            u8* qn = nm + 2 + nlen;
            u32 qavail = navail - 2 - nlen;
            if (qavail >= 2) {
                u32 qlen = be16(qn);
                if (qlen == 32 && qavail >= 34) {
                    put_be32(tmp, handle);
                    copy(tmp + 4, dig, 32);
                    sha256(tmp, 36, qd);
                    copy(qn + 2, qd, 32);
                }
            }
        }
    }
    return 1;
}

static u32 tpm_patch(const TPM_HDR* t, u32 cmd, u32 handle, u32 cap, u8* buf, u32 outlen) {
    u32 k = resp_off(buf, outlen);
    u8* base;
    u32 avail;
    if (k == 0xFFFFFFFFu) return 0;
    base = buf + k + 10;
    avail = be32(buf + k + 2) - 10;
    if (buf[k + 1] == 0x02) {            /* TPM_ST_SESSIONS: parameterSize */
        u32 psz;
        if (avail < 4) return 0;
        psz = be32(base);
        base += 4; avail -= 4;
        if (psz < avail) avail = psz;
    }
    if (cmd == 0x0000017Au && (t->flags & 1) && cap == 0x00000006u)
        return patch_caps(t, base, avail);
    if (cmd == 0x00000173u && (t->flags & 2)) return patch_public(t, handle, base, avail);
    /* TPM2_NV_Read of an endorsement-key certificate (RSA 0x01C00002, ECC
     * 0x01C0000A).  After ReadPublic is rewritten, letting the real vendor
     * certificate through would let a verifier compare its public key against
     * the fake EK and see an integrity violation.  A TPM with no EK
     * certificate provisioned is a legitimate state, so answer with
     * TPM_RC_HANDLE and a 10-byte error response instead of the certificate;
     * the verifier then has no contradictory artifact to compare. */
    if (cmd == 0x0000014Eu && (t->flags & 4) &&
        (handle == 0x01C00002u || handle == 0x01C0000Au)) {
        u8* r = buf + k;
        put_be32(r + 2, 10);        /* responseSize: header + rc only */
        put_be32(r + 6, 0x0000018Bu); /* TPM_RC_HANDLE                 */
        return 1;
    }
    return 0;
}

static int find_cmd(const u8* buf, u32 inlen, u32* out_off) {
    u32 off, limit = inlen;
    if (!buf || inlen < 10) return 0;
    if (limit > 64) limit = 64;
    for (off = 0; off + 10 <= limit; ++off) {
        u32 sz, cmd;
        if (buf[off] != 0x80) continue;
        if (buf[off + 1] != 0x01 && buf[off + 1] != 0x02) continue;
        sz = be32(buf + off + 2);
        if (sz < 10 || sz > inlen - off) continue;
        cmd = be32(buf + off + 6);
        if (cmd < 0x0000011Fu || cmd > 0x000002FFu) continue;
        *out_off = off;
        return 1;
    }
    return 0;
}

/* The reply is rewritten in the caller's buffer after the dispatch returns:
 * IOCTL_TPM_SUBMIT is METHOD_BUFFERED, TBS completes the request before
 * returning, and the IRP plus its system buffer are gone by then.  Reading or
 * writing through the IRP at this point is a use-after-free. */
static void tpm_apply(u32 cmd, u32 handle, u32 cap, u8* out, u32 outmax) {
    u32 outlen = outmax;
    if (outlen > 0x10000u) outlen = 0x10000u;
    if (!out || outlen < 10) return;
    if (tpm_patch(&g_tpm, cmd, handle, cap, out, outlen)) ++g_tpm_hits;
}

static ntstatus tpm_control(void* dev, void* irp) {
    u8* cur = *(u8**)((u8*)irp + IRP_CURSTK);
    void* orig = g_tpm_orig;
    TPM_CTX* ctx = 0;
    ntstatus st;
    if (!orig) return STATUS_UNSUCCESSFUL;
    if (cur && g_tpm_armed == 1) {
        u32 code = *(u32*)(cur + IOS_PARAMS + IOS_CTLCODE);
        if (code == IOCTL_TPM_SUBMIT) {
            u8* buf = *(u8**)((u8*)irp + IRP_SYSBUF);
            u32 inlen = *(u32*)(cur + IOS_PARAMS + IOS_INLEN);
            u32 outmax = *(u32*)(cur + IOS_PARAMS + IOS_OUTLEN);
            u8* out = *(u8**)((u8*)irp + IRP_USERBUF);
            u32 off;
            if (out && (u64)out >= 0x0000800000000000ull) out = 0;
            if (buf && out && find_cmd(buf, inlen, &off)) {
                u32 cmd = be32(buf + off + 6);
                u32 handle = 0, cap = 0;
                if (cmd == 0x00000173u && off + 14 <= inlen)
                    handle = be32(buf + off + 10);
                if (cmd == 0x0000014Eu && off + 14 <= inlen)
                    handle = be32(buf + off + 10);
                if (cmd == 0x0000017Au && off + 14 <= inlen)
                    cap = be32(buf + off + 10);
                ctx = tctx_claim();
                if (ctx) {
                    ctx->out = out;
                    ctx->cmd = cmd;
                    ctx->handle = handle;
                    ctx->outmax = outmax;
                    ctx->cap = cap;
                }
            }
        }
    }
    st = ((ntstatus(*)(void*, void*))orig)(dev, irp);
    /* TBS submits the command synchronously and the I/O manager has already
     * copied the reply into the caller's buffer; only that buffer is touched.
     * No completion routine is installed, so IRP ownership stays with TBS. */
    if (ctx) {
        if (st != (ntstatus)0x103 /* STATUS_PENDING */ &&
            NT_SUCCESS(st) && g_tpm_armed == 1)
            tpm_apply(ctx->cmd, ctx->handle, ctx->cap, (u8*)ctx->out, ctx->outmax);
        tctx_release(ctx);
    }
    return st;
}

static void write_reply(const REP* r) {
    volatile u8* rep = (volatile u8*)ch(OFF_REP);
    u32 i;
    if (!rep) return;
    /* Retract the previous reply first, so a caller waiting on a new sequence
     * cannot observe the old magic with half-written fields. */
    *(volatile u32*)rep = 0;
    _ReadWriteBarrier();
    for (i = 4; i < sizeof *r; ++i) rep[i] = ((const u8*)r)[i];
    _ReadWriteBarrier();
    *(volatile u32*)rep = r->magic;
}

/* ---- borrowed-driver retirement --------------------------------------- */
/* signeddrv.sys is a wrapper: its DriverEntry tail-calls IoCreateDriver(NULL,
 * ...), so the DRIVER_OBJECT that NtLoadDriver created has no DriverUnload and
 * NtUnloadDriver leaves the image mapped until the next boot.  The object that
 * owns the device (and the unload routine) is the one IoCreateDriver made.
 * Reach it through \Device\WinNotify, hand the service object the same unload
 * routine and device pointer, and let the I/O manager unload normally. */

static void noop_unload(void* driverObject) { (void)driverObject; }

static void* io_driver_type(void) {
    static void* cached;
    USTR n;
    wchar s[] = L"IoDriverObjectType";
    if (cached) return cached;
    n.Length = (u16)(wlen(s) * 2);
    n.MaximumLength = n.Length;
    n.Buffer = s;
    {
        void* p = MmGetSystemRoutineAddress(&n);
        if (p) cached = *(void**)p;
    }
    return cached;
}

/* The OBJECT_TYPE for driver objects.  IoDriverObjectType is a data export
 * and MmGetSystemRoutineAddress is only documented for routines, so the
 * pointer it yields is not trusted as the primary source: our own
 * DRIVER_OBJECT header carries the same type object and ObGetObjectType reads
 * it straight from the header the object manager checks against.  The data
 * export stays as a last resort. */
static void* driver_type(void) {
    void* t = g_driver_obj ? ObGetObjectType(g_driver_obj) : 0;
    return t ? t : io_driver_type();
}

static void reg_service_name(wchar* dst, const char* name, USTR* us) {
    u32 p = 0;
    put_ascii(dst, &p, "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\");
    put_ascii(dst, &p, name);
    dst[p] = 0;
    us->Length = (u16)(p * 2);
    us->MaximumLength = us->Length;
    us->Buffer = dst;
}

/* NtUnloadDriver returns success without unloading when the device still has
 * open handles or an attached filter.  Confirm that the \Driver\<name> entry
 * is gone; if it survives the grace period the vehicle is still resident. */
static ntstatus unload_verify(USTR* dn, void* type) {
    u32 i;
    for (i = 0; i < 10; ++i) {
        void* still = 0;
        ntstatus st = ObReferenceObjectByName(dn, 0x40 /* OBJ_CASE_INSENSITIVE */,
                                              0, 0, type, 0 /* KernelMode */,
                                              0, &still);
        if (!NT_SUCCESS(st)) {
            /* Only a missing name proves the object is gone.  Any other
             * failure (notably a type mismatch) means something still sits at
             * \Driver\<name>; report it instead of claiming success. */
            if (st == STATUS_OBJECT_NAME_NOT_FOUND) return STATUS_SUCCESS;
            return st;
        }
        ObfDereferenceObject(still);
        sleep_ms(20);
    }
    return STATUS_UNSUCCESSFUL;
}

static ntstatus unload_vehicle(u64 a, u64 b, u64* pprimary, u64* pcreated,
                               u64* pdev, u64* proutine) {
    char name[17];
    u8 raw[16];
    wchar dname[64], rname[192];
    USTR dn, rn;
    void *primary = 0, *dev = 0, *created = 0, *unload = 0, *file = 0;
    void* dref = 0;
    void* type;
    ntstatus st;
    u32 i;
    int busy = 0;

    if (pprimary) *pprimary = 0;
    if (pcreated) *pcreated = 0;
    if (pdev) *pdev = 0;
    if (proutine) *proutine = 0;

    copy(raw, &a, 8);
    copy(raw + 8, &b, 8);
    for (i = 0; i < 16 && raw[i]; ++i) name[i] = (char)raw[i];
    name[i] = 0;
    if (!i) return STATUS_INVALID_PARAMETER;

    {
        u32 p = 0;
        put_ascii(dname, &p, "\\Driver\\");
        put_ascii(dname, &p, name);
        dname[p] = 0;
        dn.Length = (u16)(p * 2);
        dn.MaximumLength = dn.Length;
        dn.Buffer = dname;
    }

    type = driver_type();
    if (!type) return STATUS_PROCEDURE_NOT_FOUND;
    st = ObReferenceObjectByName(&dn, 0x40 /* OBJ_CASE_INSENSITIVE */, 0, 0,
                                 type, 0 /* KernelMode */, 0, &primary);
    if (!NT_SUCCESS(st) || !primary)
        return NT_SUCCESS(st) ? STATUS_OBJECT_NAME_NOT_FOUND : st;
    if (pprimary) *pprimary = (u64)primary;

    unload = *(void**)((u8*)primary + DRV_UNLOAD);
    if (unload) {
        /* A normal driver object: the I/O manager already knows how to stop
         * it, no surgery needed.  DRVO_LEGACY_DRIVER is set because
         * NtUnloadDriver only unloads legacy drivers; a driver that created no
         * device on this object loses the flag at load time. */
        ntstatus ust;
        if (proutine) *proutine = (u64)unload;
        *(u32*)((u8*)primary + DRV_FLAGS) |= DRV_LEGACY;
        reg_service_name(rname, name, &rn);
        ust = ZwUnloadDriver(&rn);
        ObfDereferenceObject(primary);
        if (!NT_SUCCESS(ust)) return ust;
        return unload_verify(&dn, type);
    }

    /* IoCreateDriver wrapper.  The real object owns the vehicle's device and
     * its unload routine deletes the symbolic link and the device.  Open the
     * device through the I/O manager: IoGetDeviceObjectPointer hands back the
     * DEVICE_OBJECT itself, so the object type is the one in its header and no
     * name lookup with a separately resolved OBJECT_TYPE pointer is involved.
     * (The earlier data-export lookup is what returned STATUS_OBJECT_TYPE_
     * MISMATCH and left the vehicle resident.)  The returned file object holds
     * a reference on the device, so it is dropped before the unload. */
    {
        wchar devn[] = L"\\Device\\WinNotify";
        wchar linkn[] = L"\\??\\WinNotify";
        USTR un;
        un.Length = (u16)(wlen(devn) * 2);
        un.MaximumLength = un.Length;
        un.Buffer = devn;
        st = IoGetDeviceObjectPointer(&un, 0x80 /* FILE_READ_ATTRIBUTES */,
                                      &file, &dev);
        if (!NT_SUCCESS(st) || !dev) {
            /* The symbolic link is what user mode opens as \\.\WinNotify, so
             * it also reaches the device if the \Device name changed. */
            un.Length = (u16)(wlen(linkn) * 2);
            un.MaximumLength = un.Length;
            un.Buffer = linkn;
            st = IoGetDeviceObjectPointer(&un, 0x80 /* FILE_READ_ATTRIBUTES */,
                                          &file, &dev);
        }
        if (!NT_SUCCESS(st) || !dev) {
            ObfDereferenceObject(primary);
            return NT_SUCCESS(st) ? STATUS_OBJECT_NAME_NOT_FOUND : st;
        }
    }
    created = *(void**)((u8*)dev + DEV_DRVOBJ);
    if (pcreated) *pcreated = (u64)created;
    if (pdev) *pdev = (u64)dev;
    /* Pin the device object while the file object is dropped.  This raises the
     * object header's pointer count, not DEVICE_OBJECT.ReferenceCount, so the
     * I/O manager's busy precheck still sees an idle device. */
    (void)ObReferenceObjectByPointer(dev, 0, ObGetObjectType(dev), 0);
    dref = dev;
    /* The object that owns the device has to be a DRIVER_OBJECT itself before
     * its DriverUnload field can be read. */
    if (created && created != primary && ObGetObjectType(created) != type) {
        ObfDereferenceObject(file);
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if (created && created != primary)
        unload = *(void**)((u8*)created + DRV_UNLOAD);
    if (unload) {
        u64 base = *(u64*)((u8*)primary + DRV_START);
        u32 size = *(u32*)((u8*)primary + DRV_SIZE);
        if (!base || !size || (u64)unload < base || (u64)unload >= base + size)
            unload = 0;
    }
    if (proutine) *proutine = (u64)unload;
    /* Drop the open before the busy check: IopUnloadDriver refuses to unload a
     * device whose ReferenceCount is non-zero, and our own file object would
     * keep it non-zero. */
    if (file) {
        ObfDereferenceObject(file);
        file = 0;
    }
    if (!unload) {
        /* No credible unload routine: remove the device and link here and use
         * a local no-op for the I/O manager's stop step. */
        wchar ln[] = L"\\DosDevices\\WinNotify";
        USTR lu;
        lu.Length = (u16)(wlen(ln) * 2);
        lu.MaximumLength = lu.Length;
        lu.Buffer = ln;
        (void)IoDeleteSymbolicLink(&lu);
        if (dev) {
            IoDeleteDevice(dev);
            dev = 0;
        }
        unload = (void*)&noop_unload;
    }
    /* NtUnloadDriver returns success and does nothing when the device is
     * still referenced (open handle or attached filter).  The loader closes
     * its own handle before this request; if the count is still non-zero,
     * asking the I/O manager can only succeed without unloading, so report
     * that state distinctly instead. */
    busy = dev && ((*(u32*)((u8*)dev + DEV_REFCNT) != 0) ||
                   (*(void**)((u8*)dev + DEV_ATTACHED) != 0));
    if (busy) {
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        return STATUS_DEVICE_BUSY;
    }
    /* The unload routine deletes DRIVER_OBJECT.DeviceObject.  IoDeleteDevice
     * unlinks the device from the list of DEVICE_OBJECT.DriverObject (the
     * object IoCreateDriver built), so point that at the service object first:
     * otherwise the service object keeps a dangling device pointer when
     * IopDeleteDriver runs after the unload. */
    *(u32*)((u8*)primary + DRV_FLAGS) |= DRV_LEGACY;
    *(void**)((u8*)primary + DEV_DRVOBJ) = dev;
    *(void**)((u8*)primary + DRV_UNLOAD) = unload;
    if (dev) {
        void* olddrv = *(void**)((u8*)dev + DEV_DRVOBJ);
        /* IoCreateDevice gives the device a reference on the driver object it
         * points at.  Repointing the device at primary transfers that
         * reference: primary must gain one and the previous owner (created)
         * must lose one.  Without the transfer IopDeleteDevice later drops
         * DeviceObject->DriverObject once too often and bugchecks 0x18. */
        if (created && created != primary)
            *(void**)((u8*)created + DEV_DRVOBJ) = 0;
        if (olddrv != primary) {
            ObfReferenceObject(primary);
            *(void**)((u8*)dev + DEV_DRVOBJ) = primary;
            if (olddrv) ObfDereferenceObject(olddrv);
        }
        /* The file-object reference is gone; only the header pin (dref) keeps
         * the device alive, and that pin is not DEVICE_OBJECT.ReferenceCount,
         * so the I/O manager's busy precheck still sees an idle device. */
    }
    reg_service_name(rname, name, &rn);
    st = ZwUnloadDriver(&rn);
    if (NT_SUCCESS(st)) {
        /* Success is ambiguous: IopUnloadDriver returns it without doing
         * anything when the device is still referenced.  Confirm the name is
         * gone before calling the image retired. */
        ntstatus vst = unload_verify(&dn, type);
        ObfDereferenceObject(primary);
        ObfDereferenceObject(dref);
        if (NT_SUCCESS(vst)) return STATUS_SUCCESS;
        return STATUS_UNSUCCESSFUL;
    }

    /* The call was rejected before it touched the object (legacy flag,
     * registry/service lookup, or a previous partial unload).  Finish the job
     * the way IopUnloadDriver would: run the real unload routine, make the
     * object temporary and drop both references.  Driver-object deletion runs
     * IopDeleteDriver, which calls MmUnloadSystemImage for DriverSection. */
    if (!(*(u32*)((u8*)primary + DRV_FLAGS) & DRV_UNLOADING)) {
        if (unload != (void*)&noop_unload)
            ((void (*)(void*))unload)(primary);
    }
    /* The device belongs to the created object's list; IoDeleteDevice updated
     * that list, not this borrowed pointer.  Clear it so driver-object deletion
     * does not walk a freed device. */
    *(void**)((u8*)primary + DEV_DRVOBJ) = 0;
    ObMakeTemporaryObject(primary);
    /* IopUnloadDriver drops two references here: the one it took by name and
     * the one the load left on the object.  We hold the first; the second is
     * the load's.  Releasing both is what deletes the object and unmaps the
     * image. */
    ObfDereferenceObject(primary);
    ObfDereferenceObject(primary);
    ObfDereferenceObject(dref);
    return unload_verify(&dn, type);
}

/* ---- worker ------------------------------------------------------------ */
static int worker_step(void) {
    REQ q;
    REP r;
    u32 gen;
    if (g_stop) return 1;
    if (!g_view) {
        if (channel_open()) {
            volatile u32* g = (volatile u32*)ch(OFF_GEN);
            g_gen = *g + 1;
            *g = g_gen;
            g_idle = 0;
        } else {
            return 0;
        }
    }
    {
        volatile u32* g = (volatile u32*)ch(OFF_GEN);
        volatile u8* req = (volatile u8*)ch(OFF_REQ);
        if (!g || !req) return 0;
        gen = *g;
        if (gen && gen > g_gen) {
            /* A newer instance took over the channel.  Remove our hooks so
             * they do not keep rewriting I/O behind its back: returning 1
             * stops this instance permanently, and a leftover hook would
             * otherwise clobber the newer instance's rewrite on completion. */
            if (g_disk_hooked) unhook_disk();
            if (g_tpm_hooked) unhook_tpm();
            return 1;
        }
        zero(&q, sizeof q);
        {
            u32 i;
            for (i = 0; i < sizeof q; ++i) ((u8*)&q)[i] = req[i];
        }
        /* The caller waits for its own reply before sending the next request,
         * so a repeated sequence is a fresh request, not a replay.  Filtering
         * on g_last_seq would silently drop the first request of a process
         * whose seeded sequence happened to match the previous one. */
        if (q.magic != req_magic() || !q.seq) {
            if (++g_idle >= IDLE_CLOSE_LOOPS) { channel_close(); g_idle = 0; }
            return 0;
        }
        g_last_seq = q.seq;
        /* Consume the request so the next timer tick does not re-run it while
         * the caller is still reading the reply.  It also means a new process
         * can reuse any sequence without being filtered as a duplicate. */
        *(volatile u32*)req = 0;
        g_idle = 0;
    }

    zero(&r, sizeof r);
    r.seq = q.seq;
    r.status = STATUS_SUCCESS;

    if (!caller_admin(q.pid)) {
        r.status = STATUS_ACCESS_DENIED;
        r.stage = ST_DISK_NOADM;
        goto reply;
    }

    if (q.op == OP_PING) {
        r.stage = ST_PING;
        r.hits = g_gen;
        r.reserved = PROTO;
    } else if (q.op == OP_SMBIOS) {
        u8* data = (u8*)ch(OFF_DATA);
        SMB_HDR h;
        PATCH* p;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.count > SMB_MAX_PATCH ||
            q.a < sizeof h + (u64)h.count * sizeof(PATCH)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        p = g_patch_buf;
        zero(p, (u64)h.count * sizeof(PATCH));
        {
            u32 i;
            const volatile u8* src = data + sizeof h;
            for (i = 0; i < h.count * sizeof(PATCH); ++i) ((u8*)p)[i] = src[i];
        }
        r.status = do_smbios(&h, p, &r);
    } else if (q.op == OP_DISK) {
        u8* data = (u8*)ch(OFF_DATA);
        DISK_HDR h;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.count > 16 || q.a < sizeof h + (u64)h.count * sizeof(RULE)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        if (h.enabled) {
            if (!install_disk_hook()) {
                r.status = STATUS_NOT_FOUND; r.stage = ST_DISK_NODRV;
                goto reply;
            }
            g_disk_armed = 0;
            zero(g_rules, sizeof g_rules);
            {
                u32 i;
                const volatile u8* src = data + sizeof h;
                for (i = 0; i < h.count * sizeof(RULE); ++i) ((u8*)g_rules)[i] = src[i];
            }
            g_rule_count = h.count;
            g_disk_armed = 1;
            g_dump_n = 0;
            g_dump_sticky = 0;
            r.stage = ST_DISK_OK;
            r.hits = g_disk_hits;
        } else {
            unhook_disk();
            g_dump_n = 0;
            g_dump_sticky = 0;
            r.stage = ST_DISK_OK;
            r.hits = g_disk_hits;
        }
    } else if (q.op == OP_DISK_RAM) {
        /* Same rules as OP_DISK, but no hook: rewrite the cached copies in
         * pool memory so the identity survives the park unload. */
        u8* data = (u8*)ch(OFF_DATA);
        DISK_HDR h;
        u32 i;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        if (!h.count || h.count > 16 ||
            q.a < sizeof h + (u64)h.count * sizeof(RULE)) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(g_ram_rules, sizeof g_ram_rules);
        for (i = 0; i < h.count * sizeof(RULE); ++i)
            ((u8*)g_ram_rules)[i] = data[sizeof h + i];
        r.status = do_disk_ram(g_ram_rules, h.count, &r);
    } else if (q.op == OP_TPM) {
        u8* data = (u8*)ch(OFF_DATA);
        TPM_HDR h;
        if (!data || q.a < sizeof h) {
            r.status = STATUS_INVALID_PARAMETER; r.stage = ST_BAD;
            goto reply;
        }
        zero(&h, sizeof h);
        {
            u32 i;
            for (i = 0; i < sizeof h; ++i) ((u8*)&h)[i] = data[i];
        }
        if (h.enabled) {
            if (!install_tpm_hook()) {
                r.status = STATUS_NOT_FOUND; r.stage = ST_TPM_NODRV;
                goto reply;
            }
            g_tpm_armed = 0;
            g_tpm = h;
            g_tpm_armed = 1;
            r.stage = ST_TPM_OK;
        } else {
            unhook_tpm();
            r.stage = ST_TPM_OK;
        }
        r.hits = g_tpm_hits;
    } else if (q.op == OP_STAT) {
        /* Diagnostics: how much of the disk path the hook actually sees.
         * length = every device control through the hook, physical = the
         * subset carrying IOCTL_STORAGE_QUERY_PROPERTY, blocks = strings
         * replaced, hits = (pending << 32) | ok,
         * reserved = disk_armed | tpm_armed << 1 | err << 8.
         * The captured reply blob is mirrored to the data area for 'dump'. */
        u8* dst = (u8*)ch(OFF_DATA + 0x800u);
        r.stage = ST_DISK_OK;
        r.hits = ((u64)g_disk_pend << 32) | (g_disk_ok & 0xFFFFFFFFu);
        r.blocks = g_disk_patch;
        r.physical = g_disk_query;
        r.length = (u32)g_disk_calls;
        r.reserved = (u32)g_disk_armed | ((u32)g_tpm_armed << 1) |
                     ((u32)g_disk_err << 8);
        r.done = (u32)g_disk_done;
        if (dst) {
            u32 n = g_dump_n;
            if (n > sizeof g_dump) n = sizeof g_dump;
            *(u32*)dst = n;
            {
                u32 i;
                for (i = 0; i < n; ++i) dst[4 + i] = g_dump[i];
            }
        }
    } else if (q.op == OP_UNLOAD) {
        /* Retire the borrowed vehicle on behalf of user mode.  Signeddrv is an
         * IoCreateDriver wrapper, so its service object has no DriverUnload and
         * NtUnloadDriver alone leaves both the image and the staged file
         * resident.  unload_vehicle() patches the object and invokes the real
         * unload routine. */
        u64 primary = 0, created = 0, dev = 0, routine = 0;
        ntstatus st = unload_vehicle(q.a, q.b, &primary, &created, &dev,
                                     &routine);
        r.hits = primary;
        r.blocks = created;
        r.physical = dev;
        r.status = st;
        if (NT_SUCCESS(st)) {
            r.stage = ST_UNLOAD_OK;
        } else if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
            r.stage = ST_UNLOAD_NODRV;
        } else if (st == STATUS_DEVICE_BUSY) {
            r.stage = ST_UNLOAD_BUSY;
        } else if (st == STATUS_UNSUCCESSFUL) {
            /* The call returned but \Driver\<name> survived the grace
             * period: the image is still mapped. */
            r.stage = ST_UNLOAD_STUCK;
        } else {
            r.stage = ST_UNLOAD_FAIL;
        }
    } else if (q.op == OP_STOP) {
        unhook_disk();
        unhook_tpm();
        r.stage = 0x51;
        r.magic = rep_magic();
        write_reply(&r);
        return 1;
    } else {
        r.status = STATUS_INVALID_PARAMETER;
        r.stage = ST_BAD;
    }

reply:
    r.magic = rep_magic();
    write_reply(&r);
    return 0;
}

static void arm_timer(long ms) {
    KeSetTimer(g_timer, (u64)(-10000LL * (long long)ms), g_dpc);
}
static void timer_dpc(void* dpc, void* ctx, void* a1, void* a2) {
    (void)dpc; (void)ctx; (void)a1; (void)a2;
    if (g_stop) return;
    g_queued = 1;
    ExQueueWorkItem(&g_work, 1);
}
/* Hide only the object-directory entry.
 *
 * The previous implementation also unlinked InLoadOrderLinks from
 * PsLoadedModuleList, blanked the KLDR name strings, zeroed
 * DriverObject->DriverStart/DriverSize and zeroed the mapped PE header.  On
 * Windows 11 26100/26300 PatchGuard validates that list and bugchecks 0x109
 * with parameter 4 = 0x19 ("loaded module list modification") within seconds,
 * which is exactly the crash seen after every load.  The module list and the
 * image are therefore left untouched; ObMakeTemporaryObject only removes the
 * \Driver\<name> object-directory entry, which is not a PatchGuard-checked
 * structure, so the image stays resident without tripping KPP.
 *
 * The image is still not unloadable (the service key is deleted), which is
 * intended: it serves until the next boot and then disappears. */
static void hide_self(void) {
    void* drv = g_driver_obj;
    if (g_park) return;                 /* park: stay unloadable by name */
    if (g_hidden || !drv) return;
    g_hidden = 1;
    ObMakeTemporaryObject(drv);
}

/* OBJECT_HEADER.PointerCount sits in front of every object body.  The header
 * size has been 0x30 on x64 for years, and even if a build moves it the read
 * stays inside the allocation, so this is a safe diagnostic: the unload
 * routine records it to show whether extra references kept the object (and
 * therefore the image) alive after the I/O manager dropped its two. */
static u32 obj_refs(void* object) {
    return *(volatile u32*)((u8*)object - 0x30);
}

/* The I/O manager clears DRVO_LEGACY_DRIVER right after DriverEntry returns when
 * the driver created no device object, which is exactly what happens here: the
 * image only patches other drivers' objects.  NtUnloadDriver then refuses the
 * parked image, so the flag is put back from the first worker tick - that runs
 * after the post-DriverEntry bookkeeping.  The values seen before the restore,
 * together with the device list, the image section pointer, the unload pointer
 * and the object's reference count, are left in the service key so a failed
 * `park` can say what the kernel actually looked like. */
static void note_driver_state(void) {
    void* drv = g_driver_obj;
    u32 f;
    if (!drv) return;
    f = *(u32*)((u8*)drv + DRV_FLAGS);
    if (!g_mark_tick) {
        g_mark_tick = 1;
        mark_dword(L"MarkTick", f);
        mark_qword(L"MarkDev", *(u64*)((u8*)drv + DRV_DEVLIST));
        mark_qword(L"MarkSection", *(u64*)((u8*)drv + DRV_SECTION));
        mark_qword(L"MarkUnload", *(u64*)((u8*)drv + DRV_UNLOAD));
        mark_dword(L"MarkRefs", obj_refs(drv));
    }
    if (!(f & DRV_LEGACY))
        *(u32*)((u8*)drv + DRV_FLAGS) = f | DRV_LEGACY;
}

static void work_routine(void* param) {
    (void)param;
    g_queued = 0;
    if (g_stop) return;
    g_in_work = 1;
    note_driver_state();
    hide_self();
    if (worker_step()) {
        g_stop = 1;
        channel_close();
        g_in_work = 0;
        return;
    }
    if (g_stop) { g_in_work = 0; return; }
    arm_timer(g_view ? 10 : 50);
    g_in_work = 0;
}
static void driver_unload(void* driverObject) {
    long long pause;
    int i;
    if (driverObject) {
        mark_dword(L"MarkRan", *(u32*)((u8*)driverObject + DRV_FLAGS));
        mark_qword(L"MarkRanDev", *(u64*)((u8*)driverObject + DRV_DEVLIST));
        mark_qword(L"MarkRanSection",
                   *(u64*)((u8*)driverObject + DRV_SECTION));
        mark_dword(L"MarkRanRefs", obj_refs(driverObject));
    }
    g_stop = 1;
    for (i = 0; i < 100 && g_in_work; ++i) {
        pause = -10000LL;
        KeDelayExecutionThread(0, 0, &pause);
    }
    KeCancelTimer(g_timer);
    KeFlushQueuedDpcs();
    for (i = 0; i < 100 && g_queued; ++i) {
        pause = -10000LL;
        KeDelayExecutionThread(0, 0, &pause);
    }
    if (g_disk_hooked) {
        unhook_disk();
    }
    if (g_tpm_hooked) {
        unhook_tpm();
    }
    channel_close();
    mark_dword(L"MarkDone", 1);
}

ntstatus DriverEntry(void* driverObject, void* registryPath) {
    wchar park_name[] = { 'P', 'a', 'r', 'k', 0 };
    wchar chan_name[] = { 'C', 'h', 'a', 'n', 0 };
    if (_sp_reloc_anchor == 0) return STATUS_UNSUCCESSFUL;
    g_stop = 0; g_in_work = 0; g_queued = 0;
    g_view = 0; g_handle = 0; g_gen = 0; g_last_seq = 0; g_idle = 0;
    g_driver_obj = driverObject;
    g_hidden = 0;
    g_park = 0;
    g_chan[0] = 0;
    g_mark_tick = 0;
    g_svc.Buffer = 0; g_svc.Length = 0; g_svc.MaximumLength = 0;
    if (registryPath) {
        USTR* rp = (USTR*)registryPath;
        u32 i, n = (u32)(rp->Length / sizeof(wchar));
        if (n > sizeof g_svc_path / sizeof g_svc_path[0] - 1)
            n = (u32)(sizeof g_svc_path / sizeof g_svc_path[0] - 1);
        for (i = 0; i < n; ++i) g_svc_path[i] = rp->Buffer[i];
        g_svc_path[n] = 0;
        g_svc.Length = (u16)(n * 2);
        g_svc.MaximumLength = g_svc.Length;
        g_svc.Buffer = g_svc_path;
        g_park = (int)read_service_dword(&g_svc, park_name, 0);
        (void)read_service_ascii(&g_svc, chan_name, g_chan, sizeof g_chan);
    }
    g_disk_hooked = 0; g_disk_armed = 0; g_rule_count = 0;
    g_dhook_count = 0; zero(g_dhooks, sizeof g_dhooks); g_disk_hits = 0;
    zero(g_rules, sizeof g_rules);
    g_tpm_hooked = 0; g_tpm_armed = 0; g_tpm_hits = 0;
    g_tpm_file = 0; g_tpm_dev = 0; g_tpm_orig = 0;
    zero(&g_tpm, sizeof g_tpm);
    {
        u32 i;
        for (i = 0; i < 8; ++i) { g_tctx_busy[i] = 0; g_tctx[i].out = 0; }
    }
    if (driverObject) {
        *(void**)((u8*)driverObject + DRV_UNLOAD) = (void*)driver_unload;
        /* NtUnloadDriver only accepts a legacy driver.  Our image creates no
         * DEVICE_OBJECT on this object, so make the flag explicit instead of
         * depending on which build-time branch the I/O manager took.  Park
         * mode needs NtUnloadDriver to resolve this object through its service
         * key; without the flag the call is refused and the image stays.  The
         * loader clears it again once DriverEntry returns, so note_driver_state
         * restores it from the first worker tick. */
        *(u32*)((u8*)driverObject + DRV_FLAGS) |= DRV_LEGACY;
        if (g_svc.Buffer)
            mark_dword(L"MarkEntry",
                       *(u32*)((u8*)driverObject + DRV_FLAGS));
    }

    zero(&g_work, sizeof g_work);
    g_work.WorkerRoutine = work_routine;
    g_work.Parameter = 0;
    zero(g_timer, sizeof g_timer);
    zero(g_dpc, sizeof g_dpc);
    KeInitializeTimer(g_timer);
    KeInitializeDpc(g_dpc, (void*)timer_dpc, 0);
    arm_timer(200);
    return STATUS_SUCCESS;
}
