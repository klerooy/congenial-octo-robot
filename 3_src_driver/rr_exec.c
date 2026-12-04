/* rr_exec.c v3 — Section channel driver, SCM-loadable.
 *
 * The v2 source in this tree was mapper-only: DriverEntry refused to start
 * unless a mapper had already written g_iret_gadget/g_ret_gadget, and the
 * worker loop was a sketch (no section open, no target hash, cli with no sti).
 * An SCM start therefore always answered 0xC0000001 (error 31).
 *
 * This build keeps the v2 wire format and the section transport, and makes the
 * image self-contained so the normal service loader can start it:
 *
 *   - DriverEntry arms a one-shot timer; its DPC queues a work item, the work
 *     item serves one request and re-arms the timer. No thread starts in this
 *     image, so the thread list has no entry pointing into mapped pool.
 *   - The worker probes \BaseNamedObjects and \Sessions\0..15\BaseNamedObjects
 *     for the client section, bumps the generation, and serves requests.
 *   - The image gate compares PsGetProcessImageFileName() against a salted
 *     hash of "ROB RUN.exe", so the probe's own pid stops at stage 2 exactly
 *     like the old file-channel driver did.
 *   - DriverUnload stops the timer, waits for an in-flight pass, and closes the
 *     view.
 *
 * The callout stub is still linked (build_driver.bat) for a future mapper, but
 * this path never calls it.  No mapper is required to load this image.
 *
 * Channel layout (identical to v2):
 *   0x00 REQ 0x28 { magic, seq, op, pid, tid, pad, routine, context }
 *   0x40 REP 0x18 { magic, seq, status, stage, extra }
 *   0x80 ULONG generation
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef long               ntstatus;

typedef void (*DRIVER_UNLOAD_FN)(void*);

/* Force a DIR64 relocation so the PE has a non-empty Base Relocation Directory. */
ntstatus DriverEntry(void* driverObject, void* registryPath);
void* volatile _rr_reloc_anchor = (void*)&DriverEntry;

#define NT_SUCCESS(s)                  ((s) >= 0)
#define STATUS_SUCCESS                 ((ntstatus)0x00000000)
#define STATUS_UNSUCCESSFUL            ((ntstatus)0xC0000001)
#define STATUS_INVALID_PARAMETER       ((ntstatus)0xC000000D)
#define STATUS_INSUFFICIENT_RESOURCES  ((ntstatus)0xC000009A)
#define STATUS_NOT_FOUND               ((ntstatus)0xC0000225)
#define STATUS_ACCESS_DENIED           ((ntstatus)0xC0000022)

#define POOL_NX             0x200u
#define APC_BYTES           0x80u
#define SECTION_VIEW_SIZE   0x1000u
/* No request for this many 10 ms passes means the section we are polling can
 * no longer be the one clients see.  A logoff/logon or a hibernate cycle tears
 * down the session namespace while our handle keeps the old object alive, so
 * the name disappears and the worker would spin on a zombie view forever.
 * Dropping the handle lets the object die; the next client creates a fresh
 * section and the probe loop picks it up. */
#define IDLE_CLOSE_LOOPS    400u

unsigned __int64 __rdtsc(void);
#pragma intrinsic(__rdtsc)

static u32 g_pool_tag;
static u32 make_pool_tag(void) {
    unsigned __int64 t = __rdtsc();
    u32 tag = (u32)(t ^ (t >> 32)) ^ 0x9E3779B9u;
    return tag ? tag : 1u;
}

#define WIRE_KEY            0x5A5A5A6Au
#define REQ_MAGIC_ENC       (0x31515252u ^ WIRE_KEY)
#define REP_MAGIC_ENC       (0x31505252u ^ WIRE_KEY)
static volatile u32 g_wire_key = WIRE_KEY;
static u32 req_magic(void) { return REQ_MAGIC_ENC ^ g_wire_key; }
static u32 rep_magic(void) { return REP_MAGIC_ENC ^ g_wire_key; }

#define OFF_REQ             0x00u
#define OFF_REP             0x40u
#define OFF_GEN             0x80u

#define OP_PING             0x00u
#define OP_APC              0x01u
#define OP_PROTECT          0x02u
#define OP_STOP             0xFEu

#define PROT_PAGE_MASK      0x6Eu

typedef struct { u16 Length; u16 MaximumLength; unsigned short* Buffer; } USTR;
typedef struct {
    u32 Length; u32 Pad0; void* RootDirectory; USTR* ObjectName;
    u32 Attributes; u32 Pad1; void* SecurityDescriptor; void* SecurityQualityOfService;
} OBJ;

#pragma pack(push, 1)
typedef struct {
    u32 magic, seq, op, pid, tid, pad;
    u64 routine, context;
} REQ;

typedef struct {
    u32 magic, seq;
    ntstatus status;
    u32 stage;
    u64 extra;
} REP;
#pragma pack(pop)

__declspec(dllimport) ntstatus PsLookupProcessByProcessId(void* pid, void** out);
__declspec(dllimport) ntstatus PsLookupThreadByThreadId(void* tid, void** out);
__declspec(dllimport) void*    PsGetThreadProcess(void* thread);
__declspec(dllimport) char*    PsGetProcessImageFileName(void* process);
__declspec(dllimport) void     ObfDereferenceObject(void* obj);
__declspec(dllimport) void*    ExAllocatePoolWithTag(u32 pool, u64 size, u32 tag);
__declspec(dllimport) void     ExFreePoolWithTag(void* p, u32 tag);
__declspec(dllimport) void     KeInitializeApc(void* apc, void* thread, u8 state,
                                               void* kernelRoutine, void* rundownRoutine,
                                               void* normalRoutine, u8 mode, void* ctx);
__declspec(dllimport) u8       KeInsertQueueApc(void* apc, void* a1, void* a2, u8 boost);
__declspec(dllimport) void     KeStackAttachProcess(void* process, void* apcState);
__declspec(dllimport) void     KeUnstackDetachProcess(void* apcState);
__declspec(dllimport) ntstatus ZwProtectVirtualMemory(void* handle, void** base, u64* size,
                                                     u32 protect, u32* old);
__declspec(dllimport) ntstatus ZwClose(void* handle);
__declspec(dllimport) ntstatus ZwUnmapViewOfSection(void* process, void* base);
__declspec(dllimport) ntstatus ZwMapViewOfSection(void* section, void* process,
                                                  void** base, u64 zeroBits, u64 commitSize,
                                                  void* offset, u64* viewSize, u32 inherit,
                                                  u32 allocType, u32 protect);
__declspec(dllimport) ntstatus ZwOpenSection(void** handle, u32 access, OBJ* oa);
/* Deferred loop: a 10 ms timer queues one work item, the work item does one
 * pass and re-arms the timer. The work runs on a kernel worker thread whose
 * start address is inside ntoskrnl; a dedicated system thread would instead
 * start in this mapped pool image, which is visible to anything walking the
 * thread list. */
__declspec(dllimport) void     ExQueueWorkItem(void* item, u32 queueType);
__declspec(dllimport) void     KeInitializeTimer(void* timer);
__declspec(dllimport) void     KeInitializeDpc(void* dpc, void* routine, void* context);
__declspec(dllimport) u8       KeSetTimer(void* timer, u64 dueTime, void* dpc);
__declspec(dllimport) u8       KeCancelTimer(void* timer);
__declspec(dllimport) void     KeFlushQueuedDpcs(void);
__declspec(dllimport) ntstatus KeDelayExecutionThread(u8 waitMode, u8 alertable, long long* interval);

/* Referenced by callout.asm.  This SCM path never uses them. */
void*           g_real_stack;
void*           g_iret_gadget;
void*           g_ret_gadget;
u64             g_kernel_stack_base;

static void*    g_section_handle;
static void*    g_mapped_view;
static u32      g_generation;
static volatile long g_stop;
static u32      g_last_seq;
static u32      g_idle;

/* WORK_QUEUE_ITEM as ntoskrnl lays it out: two list links, routine, context.
 * The timer and DPC are opaque storage the kernel fills; only their size and
 * alignment matter here. */
typedef struct { void* Flink; void* Blink; } LIST_LINKS;
typedef void (*WORKER_ROUTINE)(void*);
typedef struct {
    LIST_LINKS List;
    WORKER_ROUTINE WorkerRoutine;
    void* Parameter;
} WORK_ITEM;
static WORK_ITEM g_work;
static __declspec(align(16)) u8 g_timer_store[0x100];
static __declspec(align(16)) u8 g_dpc_store[0x100];
static volatile long g_in_work;
static volatile long g_queued;

static u32 g_name_salt;
static u32 g_target_hash;

static u32 salted_name_hash(const char* s) {
    u32 h = 2166136261u ^ g_name_salt;
    if (!s) return 0;
    while (*s) {
        u8 c = (u8)*s++;
        if (c >= 'a' && c <= 'z') c -= 32;
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

static void init_target_hash(void) {
    /* "ROB RUN.exe", XOR 0x5A so the ASCII name is not a plain string. */
    static const u8 enc[] = {
        'R' ^ 0x5A, 'O' ^ 0x5A, 'B' ^ 0x5A, ' ' ^ 0x5A,
        'R' ^ 0x5A, 'U' ^ 0x5A, 'N' ^ 0x5A, '.' ^ 0x5A,
        'e' ^ 0x5A, 'x' ^ 0x5A, 'e' ^ 0x5A, 0
    };
    char name[16];
    u32 i;
    for (i = 0; i + 1 < sizeof enc; ++i) name[i] = (char)(enc[i] ^ 0x5A);
    name[sizeof enc - 1] = 0;
    g_target_hash = salted_name_hash(name);
}

static int image_is_target(void* process) {
    char* name;
    if (!process || !g_target_hash) return 0;
    name = PsGetProcessImageFileName(process);
    return name && salted_name_hash(name) == g_target_hash;
}

static void zero(void* p, u32 n) { u8* b = (u8*)p; while (n--) *b++ = 0; }

static void sleep_ms(long ms) {
    long long interval = -10000LL * (long long)ms;
    KeDelayExecutionThread(0, 0, &interval);
}

static u32 wlen(const unsigned short* s) {
    u32 n = 0;
    while (s[n]) ++n;
    return n;
}

static void append_ascii(unsigned short* dst, u32* pos, const char* s) {
    while (*s) dst[(*pos)++] = (unsigned short)(u8)*s++;
}

static void decode_suffix(char* out) {
    /* "W32NtfyPort_7A3F", XOR 0xA7 — the client's encoding. */
    static const u8 enc[] = {
        0xF0, 0x94, 0x95, 0xE9, 0xD3, 0xC1, 0xDE, 0xF7,
        0xC8, 0xD5, 0xD3, 0xF8, 0x90, 0xE6, 0x94, 0xE1
    };
    u32 i;
    for (i = 0; i < sizeof enc; ++i) out[i] = (char)(enc[i] ^ 0xA7);
    out[sizeof enc] = 0;
}

static void build_section_name(unsigned short* dst, u32 session, const char* suffix) {
    u32 pos = 0;
    if (session == 0) {
        append_ascii(dst, &pos, "\\BaseNamedObjects\\");
    } else {
        char num[4];
        int n = 0;
        u32 s = session;
        append_ascii(dst, &pos, "\\Sessions\\");
        do { num[n++] = (char)('0' + (s % 10)); s /= 10; } while (s);
        while (n) dst[pos++] = (unsigned short)num[--n];
        append_ascii(dst, &pos, "\\BaseNamedObjects\\");
    }
    append_ascii(dst, &pos, suffix);
    dst[pos] = 0;
}

static int open_named_section(const unsigned short* name) {
    USTR us;
    OBJ oa;
    ntstatus st;
    u64 view_size = SECTION_VIEW_SIZE;

    us.Length = (u16)(wlen(name) * 2);
    us.MaximumLength = us.Length;
    us.Buffer = (unsigned short*)name;

    zero(&oa, sizeof oa);
    oa.Length = sizeof(OBJ);
    oa.ObjectName = &us;
    oa.Attributes = 0x40;             /* OBJ_CASE_INSENSITIVE */

    st = ZwOpenSection(&g_section_handle, 0x00000007, &oa);
    if (!NT_SUCCESS(st)) {
        g_section_handle = 0;
        return 0;
    }
    /* ZwMapViewOfSection takes the section HANDLE.  MmMapViewOfSection takes a
     * referenced SECTION object pointer; passing the handle to it was the
     * v2 bug that page-faulted inside MmMapViewOfSection. */
    st = ZwMapViewOfSection(g_section_handle, (void*)-1, &g_mapped_view,
                            0, 0, 0, &view_size, 2, 0, 0x04);
    if (!NT_SUCCESS(st)) {
        ZwClose(g_section_handle);
        g_section_handle = 0;
        g_mapped_view = 0;
        return 0;
    }
    return 1;
}

static int channel_try_open(void) {
    unsigned short name[96];
    char suffix[17];
    u32 session;

    decode_suffix(suffix);
    for (session = 0; session < 16; ++session) {
        build_section_name(name, session, suffix);
        if (open_named_section(name)) return 1;
    }
    return 0;
}

static void channel_close(void) {
    if (g_mapped_view) {
        ZwUnmapViewOfSection((void*)-1, g_mapped_view);
        g_mapped_view = 0;
    }
    if (g_section_handle) {
        ZwClose(g_section_handle);
        g_section_handle = 0;
    }
}

static void copy_from_view(void* dst, const void* src, u32 n) {
    volatile u8* s = (volatile u8*)src;
    u8* d = (u8*)dst;
    u32 i;
    for (i = 0; i < n; ++i) d[i] = s[i];
}

static void write_reply(void* rep_ptr, REP* r) {
    volatile u8* d = (volatile u8*)rep_ptr;
    u8* s = (u8*)r;
    u32 i;
    /* Publish the payload first and the magic last: the client gates on magic. */
    for (i = 4; i < sizeof(REP); ++i) d[i] = s[i];
    *(volatile u32*)d = r->magic;
}

static void* channel_ptr(u32 offset) {
    if (!g_mapped_view) return 0;
    return (u8*)g_mapped_view + offset;
}

static void apc_kernel(void* apc, void** normal, void** ctx, void** a1, void** a2) {
    (void)normal; (void)ctx; (void)a1; (void)a2;
    ExFreePoolWithTag(apc, g_pool_tag);
}
static void apc_rundown(void* apc) { ExFreePoolWithTag(apc, g_pool_tag); }

static ntstatus queue_user_apc(REQ* q, REP* r) {
    void* process = 0;
    void* thread = 0;
    ntstatus st;
    void* apc;

    if (!q->pid || !q->tid || !q->routine) return STATUS_INVALID_PARAMETER;
    if (q->routine < 0x10000 || q->routine > 0x7FFFFFFEFFFFull)
        return STATUS_INVALID_PARAMETER;

    st = PsLookupProcessByProcessId((void*)(u64)q->pid, &process);
    if (!NT_SUCCESS(st)) { r->stage = 1; return st; }
    if (!image_is_target(process)) {
        ObfDereferenceObject(process);
        r->stage = 2;
        return STATUS_ACCESS_DENIED;
    }
    st = PsLookupThreadByThreadId((void*)(u64)q->tid, &thread);
    if (!NT_SUCCESS(st)) {
        ObfDereferenceObject(process);
        r->stage = 3;
        return st;
    }
    if (PsGetThreadProcess(thread) != process) {
        st = STATUS_NOT_FOUND;
        r->stage = 4;
        goto done;
    }
    apc = ExAllocatePoolWithTag(POOL_NX, APC_BYTES, g_pool_tag);
    if (!apc) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        r->stage = 5;
        goto done;
    }
    zero(apc, APC_BYTES);
    KeInitializeApc(apc, thread, 0, apc_kernel, apc_rundown,
                    (void*)q->routine, 1, (void*)q->context);
    if (!KeInsertQueueApc(apc, 0, 0, 0)) {
        ExFreePoolWithTag(apc, g_pool_tag);
        st = STATUS_UNSUCCESSFUL;
        r->stage = 6;
        goto done;
    }
    r->stage = 7;
    st = STATUS_SUCCESS;
done:
    ObfDereferenceObject(thread);
    ObfDereferenceObject(process);
    return st;
}

static ntstatus protect_range(REQ* q, REP* r) {
    void* process = 0;
    ntstatus st;
    u64 base, size;
    u32 protect = q->tid, old = 0;
    u8 apc_state[0x80];

    if (!q->pid || !q->routine) return STATUS_INVALID_PARAMETER;
    if (q->routine > 0x7FFFFFFEFFFFull) return STATUS_INVALID_PARAMETER;
    if (!protect || (protect & ~PROT_PAGE_MASK)) return STATUS_INVALID_PARAMETER;

    st = PsLookupProcessByProcessId((void*)(u64)q->pid, &process);
    if (!NT_SUCCESS(st)) { r->stage = 1; return st; }
    if (!image_is_target(process)) {
        ObfDereferenceObject(process);
        r->stage = 2;
        return STATUS_ACCESS_DENIED;
    }
    zero(apc_state, sizeof apc_state);
    KeStackAttachProcess(process, apc_state);
    base = q->routine;
    size = q->context ? q->context : 0x1000u;
    st = ZwProtectVirtualMemory((void*)-1, (void**)&base, &size, protect, &old);
    KeUnstackDetachProcess(apc_state);
    ObfDereferenceObject(process);
    r->extra = (u64)old;
    r->stage = 3;
    return st;
}

/* One pass of the worker. Returns 1 when this image should stop serving: the
 * generation was taken by another mapped image, or the client sent OP_STOP. */
static int worker_step(void) {
    REQ q;
    REP r;
    u32 gen;
    void* req_ptr;
    void* rep_ptr;
    void* gen_ptr;

    if (g_stop) return 1;
    if (!g_mapped_view) {
        if (channel_try_open()) {
            volatile u32* genp = (volatile u32*)channel_ptr(OFF_GEN);
            g_generation = *genp + 1;
            *genp = g_generation;
            g_idle = 0;
        } else {
            return 0;
        }
    }

    gen_ptr = channel_ptr(OFF_GEN);
    req_ptr = channel_ptr(OFF_REQ);
    rep_ptr = channel_ptr(OFF_REP);
    if (!gen_ptr || !req_ptr || !rep_ptr) return 0;

    gen = *(volatile u32*)gen_ptr;
    if (gen && gen > g_generation) return 1;

    zero(&q, sizeof q);
    copy_from_view(&q, req_ptr, sizeof q);
    if (q.magic != req_magic() || !q.seq || q.seq == g_last_seq) {
        if (++g_idle >= IDLE_CLOSE_LOOPS) {
            /* Stale namespace (logoff, hibernate) or an abandoned client:
             * drop the view and go back to probing for a live section. */
            channel_close();
            g_idle = 0;
        }
        return 0;
    }
    {
        /* Re-read after the magic check: the client may have started the next
         * request while this one was being copied. */
        REQ again;
        zero(&again, sizeof again);
        copy_from_view(&again, req_ptr, sizeof again);
        if (again.magic != q.magic || again.seq != q.seq) return 0;
        q = again;
    }
    g_last_seq = q.seq;
    g_idle = 0;

    zero(&r, sizeof r);
    r.seq = q.seq;
    r.status = STATUS_SUCCESS;
    r.magic = 0;

    if (q.op == OP_PING) {
        r.stage = 0x50;
        r.extra = (u64)g_generation;
    } else if (q.op == OP_APC) {
        r.status = queue_user_apc(&q, &r);
    } else if (q.op == OP_PROTECT) {
        r.status = protect_range(&q, &r);
    } else if (q.op == OP_STOP) {
        r.stage = 0x51;
        r.magic = rep_magic();
        write_reply(rep_ptr, &r);
        return 1;
    } else {
        r.status = STATUS_INVALID_PARAMETER;
        r.stage = 0x52;
    }

    r.magic = rep_magic();
    write_reply(rep_ptr, &r);
    return 0;
}

/* callout.asm's mapper bootstrap jumps here and never returns; the entry below
 * does not use this path. Kept so the linked stub still resolves. */
void worker_loop(void) {
    while (!g_stop) {
        if (worker_step()) break;
        sleep_ms(g_mapped_view ? 10 : 50);
    }
    channel_close();
}

static void arm_timer(long ms) {
    KeSetTimer(g_timer_store, (u64)(-10000LL * (long long)ms), g_dpc_store);
}

static void timer_dpc(void* dpc, void* ctx, void* a1, void* a2) {
    (void)dpc;
    (void)ctx;
    (void)a1;
    (void)a2;
    if (g_stop) return;
    g_queued = 1;
    ExQueueWorkItem(&g_work, 1 /* DelayedWorkQueue, PASSIVE_LEVEL */);
}

static void work_routine(void* parameter) {
    (void)parameter;
    g_queued = 0;
    if (g_stop) return;
    g_in_work = 1;
    if (worker_step()) {
        g_stop = 1;
        channel_close();
        g_in_work = 0;
        return;
    }
    /* Arm before clearing g_in_work: unload waits on g_in_work and then
     * cancels the timer, so a pass can never arm it after the cancel. */
    if (g_stop) { g_in_work = 0; return; }
    arm_timer(g_mapped_view ? 10 : 50);
    g_in_work = 0;
}

static void driver_unload(void* driverObject) {
    long long pause;
    int i;
    (void)driverObject;
    g_stop = 1;
    /* Wait out a pass that already started; it arms the timer before it
     * clears g_in_work, so the cancel below covers that arm too. */
    for (i = 0; i < 100 && g_in_work; ++i) {
        pause = -10000LL;   /* 1 ms */
        KeDelayExecutionThread(0, 0, &pause);
    }
    KeCancelTimer(g_timer_store);
    /* A DPC that was already running may have queued the work item just
     * before the cancel. Flush the DPCs, then wait for that work item to
     * run and see g_stop; only then can this image go away. */
    KeFlushQueuedDpcs();
    for (i = 0; i < 100 && g_queued; ++i) {
        pause = -10000LL;   /* 1 ms */
        KeDelayExecutionThread(0, 0, &pause);
    }
    channel_close();
}

ntstatus DriverEntry(void* driverObject, void* registryPath) {
    (void)registryPath;

    /* Reference the anchor so the linker keeps its DIR64 relocation. */
    if (_rr_reloc_anchor == (void*)0) return STATUS_UNSUCCESSFUL;

    /* A manual mapper owns the allocation, so do not assume it zeroed the
     * uninitialised tail: every state word the worker reads starts here. */
    g_stop = 0;
    g_in_work = 0;
    g_queued = 0;
    g_mapped_view = 0;
    g_section_handle = 0;
    g_generation = 0;
    g_last_seq = 0;
    g_idle = 0;

    g_pool_tag = make_pool_tag();
    g_name_salt = (u32)(__rdtsc() ^ (__rdtsc() >> 32));
    init_target_hash();

    if (driverObject) {
        *(DRIVER_UNLOAD_FN*)((u8*)driverObject + 0x68) = driver_unload;
    }

    KeInitializeTimer(g_timer_store);
    KeInitializeDpc(g_dpc_store, (void*)timer_dpc, 0);
    g_work.List.Flink = 0;
    g_work.List.Blink = 0;
    g_work.WorkerRoutine = work_routine;
    g_work.Parameter = 0;

    arm_timer(1);
    return STATUS_SUCCESS;
}
