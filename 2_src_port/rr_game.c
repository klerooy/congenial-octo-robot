/* rr_game.c - Discover live ROB RUN objects and build render snapshots.
 *
 * The preferred roster comes from the active world dictionary. Bounded
 * instance scans provide a fallback when anchors cannot be resolved. A
 * background worker refreshes the roster and world caches; the sampling path
 * copies published entries under a lock, then reads transforms and rigs.
 *
 * Managed field offsets come from the generated headers. Native transforms,
 * generic wrappers and camera layouts use separately checked assumptions.
 * All cached addresses must be validated after scene or process changes.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>
#include <stdlib.h>
#include <intrin.h>

#include "rr_mem.h"
#include "rr_unity.h"
#include "rr_chain.h"
#include "menu_bridge.h"
#include "rr_game.h"
#include "rr_aim.h"
#include "robrun_offsets.h"
/* Concrete PositionModel fields come from the supplemental SDK. The requested
 * base header is kept verbatim, including its generic +0x38 position offsets. */
#undef RR_OFF_CONTAINER_POS
#undef RR_OFF_VEHICLE_LOOT_POS
#include "robrun_sdk_offsets.h"
#include "rr_cham_model.h"
#include "rr_rig_map.h"
#include "rr_body_joints.h"
#include "rr_cam_offsets.h"

/* Runtime artifacts stay out of the game folder: EAC scans it, and a file
 * named discovery.log beside ROB RUN.exe is a fingerprint. %LOCALAPPDATA% is
 * writable from the game process and survives a restart.
 * Built with Win32 only: tls_mark runs before the CRT has per-thread data, so
 * this cannot use getenv or _snprintf_s. */
static void artifact_path(const char* name, char* out, size_t n) {
    char base[512];
    size_t i = 0, j;
    DWORD len = GetEnvironmentVariableA("LOCALAPPDATA", base, (DWORD)sizeof base);
    if (!len || len >= sizeof base)
        len = GetEnvironmentVariableA("TEMP", base, (DWORD)sizeof base);
    if (len && len < sizeof base) {
        char dir[512];
        for (j = 0; base[j] && i + 1 < sizeof dir; ++j) dir[i++] = base[j];
        {
            const char* tail = "\\RobRun";
            for (j = 0; tail[j] && i + 1 < sizeof dir; ++j) dir[i++] = tail[j];
        }
        dir[i] = 0;
        CreateDirectoryA(dir, NULL);
        i = 0;
        for (j = 0; dir[j] && i + 1 < n; ++j) out[i++] = dir[j];
        if (i + 1 < n) out[i++] = '\\';
    } else {
        i = 0;
    }
    for (j = 0; name[j] && i + 1 < n; ++j) out[i++] = name[j];
    out[i] = 0;
}

/* Discovery timing log, kept small and only at stage boundaries so a cold
 * start can be timed without guessing. */
static void dlog(const char* fmt, ...) {
    char path[512];
    artifact_path("discovery.log", path, sizeof path);
    FILE* f = fopen(path, "a");
    if (!f) return;
    fprintf(f, "%lu ", (unsigned long)GetTickCount());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}
#include "rr_pose_gate.h"
#include "rr_cham_coherence.h"
#include "rr_world_marker_select.h"
#include "rr_hiding.h"

/* ---- per-thread data without the loader -----------------------------------
 *
 * A hand-mapped image has no TLS index, and the slot array the loader keeps in
 * the TEB is not a safe place to claim one: entries past the loader's bitmap
 * hold whatever the allocator left there, and that differs thread to thread, so
 * a slot that reads empty on the main thread can hold somebody else's block on
 * the next. Learning that costs a wild write into the image's TLS offsets.
 *
 * Fiber local storage instead. FlsAlloc hands out a slot from the same table
 * the loader manages, so nothing can collide with a loaded module; FlsGetValue
 * works on any thread, including threads this image created and the loader has
 * never seen; and the cleanup callback frees the block when the thread exits.
 * What used to be five `__declspec(thread)` statics is one struct, claimed on
 * first use. This is why the image has no TLS directory at all. */
typedef struct {
    uint8_t scan_a[0x10000];       /* char_scan_thread                          */
    uint8_t scan_b[0x10000];       /* cam_scan_thread                           */
    uint8_t scan_c[0x10000];       /* world_scan_thread                         */
    uint8_t scan_d[0x10000];       /* scene_search_thread                       */
    uint8_t pat[0x10000 + 128];    /* pat_thread                                */
    uint8_t hit[0x10000 + 128];    /* hit_thread                                */
    uint64_t cached_world, cached_local, cached_event;
    DWORD    validated_at;
    int      ok;                   /* last rr_read result on this thread        */
} RR_TD;

static DWORD g_td_key;
static volatile LONG g_td_key_ready;

static void CALLBACK td_cleanup(PVOID p) {
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

void rr_td_init(void) {
    DWORD k;
    if (InterlockedCompareExchange(&g_td_key_ready, 1, 0) != 0) return;
    k = FlsAlloc(td_cleanup);
    if (k == FLS_OUT_OF_INDEXES) {
        g_td_key = 0;
        return;
    }
    g_td_key = k;
}

RR_TD* rr_td(void) {
    RR_TD* p;
    if (!g_td_key_ready || !g_td_key) return NULL;
    p = (RR_TD*)FlsGetValue(g_td_key);
    if (p) return p;
    p = (RR_TD*)VirtualAlloc(NULL, sizeof *p, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    if (!FlsSetValue(g_td_key, p)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

int* rr_td_ok(void) {
    RR_TD* p = rr_td();
    return p ? &p->ok : NULL;
}

/* CRT-free progress marker: during bring-up the logger itself is still
 * suspect, so the marker uses raw file handles and hand-rolled hex only. */
static char* mark_hex(char* p, unsigned long long v) {
    int shift;
    for (shift = 60; shift >= 0; shift -= 4)
        *p++ = "0123456789ABCDEF"[(v >> shift) & 0xF];
    return p;
}

static void tls_mark(const char* what, unsigned long long a, unsigned long long b) {
    char path[512];
    HANDLE h;
    char line[192];
    char* p = line;
    DWORD wrote = 0;
    artifact_path("rr_int.raw", path, sizeof path);
    h = CreateFileA(path, FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    p = mark_hex(p, (unsigned long long)GetCurrentThreadId());
    *p++ = ' ';
    while (*what && p < line + 64) *p++ = *what++;
    *p++ = ' ';
    p = mark_hex(p, a);
    *p++ = ' ';
    p = mark_hex(p, b);
    *p++ = '\r';
    *p++ = '\n';
    WriteFile(h, line, (DWORD)(p - line), &wrote, NULL);
    CloseHandle(h);
}

/* These fields are read as packed XYZ triples below. A new SDK layout must
 * fail compilation rather than silently keep using a twelve-byte read. */
#if RR_OFF_POS_Y != RR_OFF_POS_X + 4 || RR_OFF_POS_Z != RR_OFF_POS_X + 8 || \
    RR_OFF_INTERACT_POS_Y != RR_OFF_INTERACT_POS_X + 4 || \
    RR_OFF_INTERACT_POS_Z != RR_OFF_INTERACT_POS_X + 8
#error Position fields are no longer contiguous; update the position reader.
#endif

#define RUNTIME_FILE "robrun_runtime.txt"

/* Generic-wrapper offsets (measured, not in the metadata):
 *   PrimitiveData<T>.value +0x18, ReferenceData<T>.value +0x18,
 *   EnumItem.Index +0x18 (the phase items have no Id string). */
#define RR_OFF_PRIM_VALUE 0x18
#define RR_OFF_REF_VALUE  0x18
#define RR_OFF_DESC_NAME  0x10
/* BattleCharacterEntityModel.SimulatedModel: the interpolated character model
 * the renderer draws (Game.Battle.EntityModel.BattleCharacter). */
#define RR_OFF_ENTITY_SIMULATED 0x30
#define TR_READ_LEN  (RR_OFF_CTM_ROLL + 4 - RR_OFF_CTM_X)   /* X..Roll = 24 B */
#define XF_THREADS 8
#define BATCH_MAX 64
static void xf_pool_init(void);
#define MAX_HITS 64
static uint32_t g_saved_pid = 0;
static uint64_t g_saved_world = 0;
static uint64_t g_k_world;
static uint64_t g_world;
static uint64_t g_battle = 0;
static uint64_t g_battle_model = 0;
static uint64_t g_views_updater = 0;
static volatile LONG64 g_time_model;
static volatile LONG64 g_time_world;
static volatile LONG g_tick_period;
/* Number of markers corrected by tick extrapolation in the last snapshot.
 * A successful mesh pose overrides extrapolation, so zero is valid when rigs
 * provide every displayed position.
 */
static volatile LONG g_ex_count;
static int g_pose_clock_changed;
static int g_pose_diag_enabled;
static RR_POSE_DIAG g_pose_diag;
void game_pose_diag_enable(void) { memset(&g_pose_diag,0,sizeof(g_pose_diag)); g_pose_diag_enabled=1; }
RR_POSE_DIAG game_pose_diag_results(void) { return g_pose_diag; }
static uint64_t g_aim_updater = 0;
#define MAX_CANDS 16
static uint64_t g_hits[MAX_HITS];
static volatile LONG g_nhits;
static uint64_t g_cands[MAX_CANDS];
static int g_ncands;
static void collect_hits(const char* name);
static void collect_candidates(const char* name);
static void find_heap_regions(void);
static uint64_t resolve_class(const char* name);
static uint64_t il2cpp_api_class_scan(const char* want);
static int class_has_field(uint64_t klass, const char* want);
static void collect_hits_reset(void);
static void collect_hits_clear_hint(void);
static int  g_batch_state = 0;   /* 0 unknown, 1 batch works, -1 unsupported */

#define SCAN_THREADS 8

static uint64_t g_name_lo = 0x13800000000ULL, g_name_hi = 0x13A00000000ULL;
static uint64_t g_inst_lo = 0x13A00000000ULL, g_inst_hi = 0x13E00000000ULL;

static uint64_t g_module = 0;
static uint64_t g_cam_obj = 0;
static uint64_t g_k_cam = 0;
static uint64_t g_k_char = 0;
static uint64_t g_k_entry = 0;
static float    g_fov = 60.0f;
static DWORD    g_last_scan = 0;
static uint64_t g_anchor = 0;       /* first character of the last scan    */
static char     g_status[256] = "idle";

typedef struct { float p[4], q[4], s[4]; } MESH_TRS;
typedef struct {
    uint64_t obj, tr, skel;
    /* Both transforms so the renderer can fall back to the replicated copy
     * while the interpolated model is still unpositioned after a stream-in. */
    uint64_t tr_server, tr_sim;
    RR_V3 hidden_pos;
    RR_V3 hidden_anchor;
    int hidden_in_object;
    uint64_t mesh_h;
    int      mesh_idx[5];
    uint64_t mesh_native[5];
    int      mesh_first, mesh_span;
    int      cham_idx[RR_CHAM_BONES];
    uint64_t cham_native[RR_CHAM_BONES];
    int      cham_ready;
    DWORD    mesh_view_at;          /* last fully validated view mapping */
    int32_t  id;
    int64_t  public_id;
    int      armor, crouch, local, is_npc, in_party;
    int      knocked, knocked_state;
    unsigned knocked_src;
    int64_t  ko_end, rv_end, kd_end;
    int      inveh, vehicle_id;
    float    dist;
    char     role[20];
    char     clan_tag[64];
    char     weapon[20];
    char     veh[20];
    char     name[RR_NAME_MAX];
} ENT_CACHE;
static void cache_cham_rig(ENT_CACHE* e, const ENT_CACHE* previous);

/* Per-character pose cache and its last use time. */
typedef struct {
    uint64_t obj;
    DWORD    t;
    int      ok;
    uint64_t cham_root;
    DWORD    cham_time;
    RR_V3    cham_origin;
    float    cham_skin[RR_CHAM_BONES][12];
    uint64_t mesh_h, mesh_head;
    DWORD    mesh_time;
    int      mesh_valid, mesh_cham_valid, mesh_cham_ready;
    int      mesh_nbones, mesh_full_rig, mesh_group[4];
    float    diag_quat[2][3][4];
    int      diag_quat_count;
    float    diag_rotation_history[3][8][4];
    int      diag_rotation_count;
    float    cham_yaw;
    unsigned cham_hold_since;
    int      cham_hold_pending;
    RR_V3    mesh_origin;
    float    mesh_bone[RR_MAX_BONES][3];
    RR_V3    mesh_feet, mesh_top;
    /* Last published feet/top, kept across frames so a fallback to the
     * replicated transform does not make the box jump between two anchors. */
    RR_V3    pub_pos, pub_top;
    DWORD    pub_time;
    int      pub_valid;
    RR_POSE_GATE arm_gate[2];
    RR_POSE_GATE torso_gate;
    RR_POSE_GATE head_gate;
    MESH_TRS torso_trs[4];
    MESH_TRS head_trs[RR_RIG_L_ARM_0_JNT-RR_RIG_M_HEAD_1_JNT];
    MESH_TRS arm_trs[RR_RIG_R_ARMTWIST_JNT-RR_RIG_L_ARM_0_JNT+1];
} MOTION;
#define MOTION_SLOTS 96
static MOTION g_motion[MOTION_SLOTS];

static MOTION* motion_slot(uint64_t obj) {
    int free_i = -1;
    for (int i = 0; i < MOTION_SLOTS; i++) {
        if (g_motion[i].ok && g_motion[i].obj == obj) return &g_motion[i];
        if (!g_motion[i].ok && free_i < 0) free_i = i;
    }
    if (free_i < 0) {
        free_i = 0;
        for (int i = 1; i < MOTION_SLOTS; i++)
            if (g_motion[i].t < g_motion[free_i].t) free_i = i;
    }
    memset(&g_motion[free_i], 0, sizeof(MOTION));
    g_motion[free_i].obj = obj;
    return &g_motion[free_i];
}

static ENT_CACHE g_cache[RR_MAX_PLAYERS];   /* published snapshot            */
static ENT_CACHE g_stage[RR_MAX_PLAYERS];   /* scan target                   */
#define RR_MAX_VEHICLES 128
#define RR_VEHICLE_POSE_DEPTH 8
typedef struct {
    uint64_t obj, klass, tr, marker_transform, marker_native, marker_h;
    uint64_t render_trs[RR_VEHICLE_POSE_DEPTH];
    int render_depth;
    uint64_t render_transform, render_native, render_hierarchy;
    int render_index;
    DWORD render_view_at;
    int32_t id; int kind, occupants, occupants_known, marker_idx;
    int64_t owner_public_id;
    int owner_known;
    char owner_name[RR_NAME_MAX];
    char name[RR_NAME_MAX];
    char role[20];
} VEH_CACHE;
static VEH_CACHE g_vehicles[RR_MAX_VEHICLES], g_vehicles_stage[RR_MAX_VEHICLES];
static int g_nvehicles;
static uint64_t g_vehicle_world;
static unsigned g_vehicle_generation;
#define RR_MAX_LOOT 192
typedef struct {
    int32_t id;
    int kind, rarity;
    int base_price, sell_price;
    unsigned price_flags;
    RR_V3 pos;
    char name[RR_NAME_MAX];
    /* Addresses retained from the validated loot chain for later write
     * requests. Zero means unavailable. Revalidate before each write because
     * an object can move or be recycled after the cache is published.
     */
    uint64_t obj;        /* LootNodeModel / RandomLootObjectModel            */
    uint64_t pos_addr;   /* the Vector3 position inside its description      */
    uint64_t flag_addr;  /* the BoolData payload: taken (kind 1) / empty (2) */
    /* Retain the resolved description objects for diagnostics so a dump uses
     * the same chain that produced the displayed entry.
     */
    uint64_t desc;       /* LocationLootNodeDescription / RandomLootObject.. */
    uint64_t loot;       /* LootNodeLootDescription / LootObjectItemDesc..   */
    uint64_t inv;        /* InventoryItemDescription                         */
} LOOT_CACHE;
static LOOT_CACHE g_loot[2][RR_MAX_LOOT];
static int g_nloot[2];
static uint64_t g_loot_world[2];
static DWORD g_loot_stamp[2];
#define RR_MAX_WORLD_MARKERS 256
static LOOT_CACHE g_world_markers[RR_MAX_WORLD_MARKERS];
static int g_nworld_markers;
static uint64_t g_markers_world;
static DWORD g_markers_stamp;
static void cache_world_markers(void);
#define RR_MAX_LOOT_ENTS 512
typedef struct {
    RR_V3 pos;
    char name[64];
    int kind;       /* renderer kinds: 1 random, 2 cash/node, 5 dropped, 6 vehicle */
    int rarity;
    int32_t id;
    uint64_t obj;
    /* The Vector3 this entry reported, kept so the auto-loot driver can write
     * the local player's position over it. Zero when the chain had no vector. */
    uint64_t pos_addr;
    /* The description that owns pos_addr for the description-backed kinds.
     * Re-checked together with the model link before a write, so a recycled
     * address cannot receive loot data. Zero for dropped/vehicle loot. */
    uint64_t desc;
} LOOT_ENT_CACHE;
static LOOT_ENT_CACHE g_loot_ents[RR_MAX_LOOT_ENTS];
static int g_nloot_ents;
static uint64_t g_loot_ents_world;
static DWORD g_loot_ents_stamp;
static void cache_loot_entities(void);
static int       g_ncache = 0;
static int       g_stage_n = 0;
static volatile unsigned g_scene_generation = 1;  /* bumped whenever the world changes */
static CRITICAL_SECTION g_cache_cs;
static int       g_cs_ready = 0;
static volatile LONG g_worker_started = 0;

typedef RR_HIDE_OBJECT HIDE_OBJECT;
static HIDE_OBJECT g_hide_objects[RR_MAX_HIDE_OBJECTS];
static RR_HIDE_SNAPSHOT g_hide_snapshot;
static int g_nhide_objects;
static uint64_t g_hide_world;
static DWORD g_hide_stamp;
static void cache_hide_objects(void);

/* Drop every cache resolved against one WorldEntitiesModel. A scene change
 * recycles object addresses, so a cached position/flag address may now point
 * into a different object; publishing zero counts makes every reader and the
 * loot writers ignore it until the worker rebuilds the cache for the new
 * world. The read thread copies the same fields under this lock. */
static void reset_scene_caches(void) {
    ++g_scene_generation;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    g_ncache = 0;
    g_nvehicles = 0;
    g_nloot[0] = g_nloot[1] = 0;
    g_loot_world[0] = g_loot_world[1] = 0;
    g_loot_stamp[0] = g_loot_stamp[1] = 0;
    g_nloot_ents = 0;
    g_loot_ents_world = 0;
    g_loot_ents_stamp = 0;
    g_nworld_markers = 0;
    g_markers_world = 0;
    g_markers_stamp = 0;
    g_nhide_objects = 0;
    memset(&g_hide_snapshot, 0, sizeof(g_hide_snapshot));
    g_hide_world = 0;
    g_hide_stamp = 0;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    memset(g_motion, 0, sizeof(g_motion));
}

/* Status. */

static void set_status(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_status, sizeof(g_status), fmt, ap);
    va_end(ap);
}

void game_status(char* out, size_t n) {
    if (!out || !n) return;
    LONG period = InterlockedCompareExchange(&g_tick_period, 0, 0);
    if (period > 0) snprintf(out, n, "%s tick=%ldms", g_status, period);
    else snprintf(out, n, "%s timing=unavailable", g_status);
}
/* ---------------------------------------------------------------- offsets --- */

/* Read a NUL-terminated C string from the target. Returns its length; zero
 * means the first byte was unreadable or NUL. */
static int rr_cstr(uint64_t addr, char* out, int cap) {
    if (!out || cap <= 1) return 0;
    int i = 0;
    for (; i < cap - 1; ++i) {
        char ch = 0;
        if (!rr_read(addr + (uint64_t)i, &ch, 1)) break;
        out[i] = ch;
        if (!ch) return i;
    }
    out[i] = 0;
    return i;
}

/* Dump Il2CppClass.fields for one class: name and instance offset per field.
 * The fields pointer sits at +0x80 and FieldInfo has a 0x20 stride with the
 * name at +0x00 and the offset at +0x18 for this runtime. The walk stops at the
 * first entry whose name is not a printable string, so a wrong count cannot
 * walk into unrelated memory. */
int game_dump_class(const char* name, FILE* f) {
    if (!f || !name) return 0;
    uint64_t cls = resolve_class(name);
    if (!PL(cls)) {
        fprintf(f, "== %s: NOT FOUND\n", name);
        return 0;
    }
    char cname[160] = {0};
    rr_cstr(rr_u64(cls + U_CLASS_NAME), cname, sizeof(cname));
    uint64_t fields = rr_u64(cls + 0x80);
    uint64_t statics = rr_u64(cls + U_CLASS_STATIC);
    unsigned c118 = rr_u32(cls + 0x118) & 0xFFFFu;
    unsigned c120 = rr_u32(cls + 0x120) & 0xFFFFu;
    fprintf(f, "== %s cls=0x%llX name='%s' statics=0x%llX fields=0x%llX "
               "count@118=%u count@120=%u\n",
            name, (unsigned long long)cls, cname, (unsigned long long)statics,
            (unsigned long long)fields, c118, c120);
    if (!PL(fields)) return 0;

    /* field_count is the low 16 bits at +0x120 on this runtime; +0x118 reads 1
     * (a different field). The printable-name check below is the second guard,
     * because walking past the array runs into the next class's FieldInfo. */
    int max_fields = (int)c120;
    if (max_fields <= 0 || max_fields > 1024) max_fields = 1024;

    int written = 0;
    for (int i = 0; i < max_fields; ++i) {
        uint64_t fi = fields + (uint64_t)i * 0x20;
        uint64_t np = rr_u64(fi);
        if (!PL(np)) break;
        char fn[160] = {0};
        if (rr_cstr(np, fn, sizeof(fn)) <= 0) break;
        unsigned char c0 = (unsigned char)fn[0];
        if (c0 < 0x20 || c0 > 0x7E) break;
        int32_t off = (int32_t)rr_u32(fi + 0x18);
        fprintf(f, "   %-52s 0x%X\n", fn, (unsigned)off);
        ++written;
    }
    fprintf(f, "   (%d fields)\n", written);
    return written;
}

/* Scan the target module's writable sections for a pointer equal to value. The
 * static-field global is a .data pointer to the class's static storage, which
 * is exactly what the generated RR_SF_* macro has to encode. */
static int rr_scan_module_ptr(uint64_t value, uint32_t* rva_out) {
    uint64_t base = g_module;
    if (!PL(base) || !PL(value)) return 0;

    uint8_t dos[0x40];
    if (!rr_read(base, dos, sizeof(dos))) return 0;
    int32_t e_lfanew = 0;
    memcpy(&e_lfanew, dos + 0x3C, 4);
    if (e_lfanew <= 0 || e_lfanew > 0x1000) return 0;
    uint32_t sig = 0;
    if (!rr_read(base + (uint64_t)e_lfanew, &sig, 4) || sig != 0x00004550u) return 0;
    uint16_t nsec = 0, optsz = 0;
    rr_read(base + (uint64_t)e_lfanew + 6, &nsec, 2);
    rr_read(base + (uint64_t)e_lfanew + 0x14, &optsz, 2);
    uint64_t sec = base + (uint64_t)e_lfanew + 24 + optsz;

    static uint8_t buf[0x10000];
    for (int i = 0; i < nsec && i < 96; ++i) {
        uint8_t sh[40];
        if (!rr_read(sec + (uint64_t)i * 40, sh, sizeof(sh))) break;
        uint32_t vsize = 0, vaddr = 0, chars = 0;
        memcpy(&vsize, sh + 8, 4);
        memcpy(&vaddr, sh + 12, 4);
        memcpy(&chars, sh + 36, 4);
        if (!(chars & 0x80000000u)) continue;       /* writable sections only */
        if (vsize == 0 || vsize > 0x4000000u) continue;
        for (uint64_t off = 0; off + 8 <= vsize; off += sizeof(buf)) {
            size_t n = (size_t)((vsize - off) < sizeof(buf) ? (vsize - off) : sizeof(buf));
            if (!rr_read(base + vaddr + off, buf, n)) continue;
            for (size_t k = 0; k + 8 <= n; k += 8) {
                uint64_t v = 0;
                memcpy(&v, buf + k, 8);
                if (v == value) {
                    *rva_out = vaddr + (uint32_t)off + (uint32_t)k;
                    return 1;
                }
            }
        }
    }
    return 0;
}

int game_dump_static(const char* name, FILE* f) {
    if (!f || !name) return 0;
    uint64_t cls = resolve_class(name);
    if (!PL(cls)) {
        fprintf(f, "STATIC %s: class not found\n", name);
        return 0;
    }
    uint64_t statics = rr_u64(cls + U_CLASS_STATIC);
    if (!PL(statics)) {
        fprintf(f, "STATIC %s: no static storage\n", name);
        return 0;
    }
    uint32_t rva = 0;
    if (rr_scan_module_ptr(statics, &rva)) {
        fprintf(f, "STATIC %s rva=0x%X statics=0x%llX\n", name, rva,
                (unsigned long long)statics);
        return 1;
    }
    fprintf(f, "STATIC %s: no .data pointer found (statics=0x%llX)\n", name,
            (unsigned long long)statics);
    return 0;
}

/* ---- runtime method addresses (--methoda) ---------------------------------
 *
 * Method addresses are not recoverable from the file (see
 * docs/il2cpp_signatures.md), but they are in the live class object:
 * Il2CppClass points at an array of MethodInfo*, and MethodInfo carries the
 * native entry point. The array's offset moves between Unity versions, so it
 * is found rather than assumed: every candidate pointer in the class header is
 * followed and its entries validated - the method pointer must land inside the
 * loaded GameAssembly image, the name must be a printable C string, and the
 * klass back-pointer identifies the owning type. A wrong candidate fails on the
 * first entry, which is what keeps a mis-identified offset from printing
 * garbage as addresses.
 */

static int method_entry_ok(uint64_t mi, uint64_t modbase, uint32_t modsize,
                           char* name_out, int cap, uint64_t* ptr_out, int* stub_out) {
    uint8_t hdr[0x20];
    uint64_t mp, np;
    if (!PL(mi) || !rr_read(mi, hdr, sizeof hdr)) return 0;
    memcpy(&mp, hdr, 8);
    memcpy(&np, hdr + 0x10, 8);
    if (mp < modbase || mp >= modbase + (uint64_t)modsize) return 0;
    if (rr_cstr(np, name_out, cap) <= 0) return 0;
    if ((unsigned char)name_out[0] < 0x20 || (unsigned char)name_out[0] > 0x7E) return 0;
    if (ptr_out) *ptr_out = mp;
    if (stub_out) *stub_out = (rr_u64(mi + 0x18) == 0);
    return 1;
}

static int str_has_ci(const char* hay, const char* needle) {
    size_t n;
    if (!hay || !needle) return 0;
    n = strlen(needle);
    if (!n) return 1;
    for (; *hay; ++hay)
        if (_strnicmp(hay, needle, n) == 0) return 1;
    return 0;
}

/* Locate a class's method table. Returns the array pointer (0 when no
 * candidate passes), with the discovered header offset, the sample score and
 * the module image the entries were validated against. */
static uint64_t class_method_table(uint64_t cls, uint64_t* modbase_out,
                                   uint32_t* modsize_out, int* off_out, int* sample_out) {
    uint64_t modbase = 0, arr = 0;
    uint32_t modsize = 0;
    uint8_t head[0x200];
    char mn[192];
    int off, best_off = -1, best_hits = 0;

    if (!PL(cls)) return 0;
    if (!rr_module("GameAssembly.dll", &modbase, &modsize) || !modbase || !modsize) return 0;
    if (!rr_read(cls, head, sizeof head)) return 0;

    for (off = 0x80; off <= 0x1A0; off += 8) {
        uint64_t cand = 0, mi[16];
        int k, good = 0;
        memcpy(&cand, head + off, 8);
        if (!PL(cand)) continue;
        if (!rr_read(cand, mi, sizeof mi)) continue;
        for (k = 0; k < 16; ++k) {
            if (!method_entry_ok(mi[k], modbase, modsize, mn, sizeof mn, NULL, NULL)) break;
            ++good;
        }
        /* Four consecutive valid entries is far past coincidence. */
        if (good >= 4 && good > best_hits) {
            best_hits = good;
            best_off = off;
            arr = cand;
        }
    }
    if (best_off < 0) return 0;
    if (modbase_out) *modbase_out = modbase;
    if (modsize_out) *modsize_out = modsize;
    if (off_out) *off_out = best_off;
    if (sample_out) *sample_out = best_hits;
    return arr;
}

int game_dump_methods(const char* name, const char* filter, FILE* f) {
    uint64_t cls, modbase = 0, arr;
    uint32_t modsize = 0;
    char cname[160] = {0}, mn[192];
    int off = 0, sample = 0, total = 0, shown = 0;

    if (!f || !name) return 0;
    cls = resolve_class(name);
    if (!PL(cls)) {
        fprintf(f, "== %s: NOT FOUND\n", name);
        return 0;
    }
    arr = class_method_table(cls, &modbase, &modsize, &off, &sample);
    rr_cstr(rr_u64(cls + U_CLASS_NAME), cname, sizeof cname);
    if (!arr) {
        fprintf(f, "== %s cls=0x%llX name='%s': no method table in 0x80..0x1A0\n",
                name, (unsigned long long)cls, cname);
        return 0;
    }

    fprintf(f, "== %s cls=0x%llX name='%s' methods=0x%llX off=0x%X sample=%d/16 "
               "module=0x%llX+0x%X\n",
            name, (unsigned long long)cls, cname, (unsigned long long)arr, off,
            sample, (unsigned long long)modbase, modsize);

    for (total = 0; total < 4096; ++total) {
        uint64_t mi = rr_u64(arr + (uint64_t)total * 8), mp = 0;
        int detached = 0;
        if (!rr_ok()) break;
        if (!method_entry_ok(mi, modbase, modsize, mn, sizeof mn, &mp, &detached)) break;
        if (filter && *filter && !str_has_ci(mn, filter)) continue;
        /* detached marks an entry whose klass back-pointer is null, which is
         * how generic-instantiation stubs show up; the address is still real. */
        fprintf(f, "   %-4s GameAssembly+0x%06X  %s\n",
                detached ? "stub" : "", (unsigned)(mp - modbase), mn);
        ++shown;
    }
    fprintf(f, "   (%d methods, %d shown)\n", total, shown);
    return shown;
}

/* ---- class and method resolution for the invocation transport ------------- */

uint64_t game_class_addr(const char* name) {
    if (!name || !*name) return 0;
    return resolve_class(name);
}

uint64_t game_find_method(uint64_t cls, const char* name, int occurrence) {
    uint64_t modbase = 0, arr;
    uint32_t modsize = 0;
    char mn[192];
    int off = 0, sample = 0, hit = 0;

    if (!PL(cls) || !name || !*name) return 0;
    if (occurrence < 0) occurrence = 0;
    arr = class_method_table(cls, &modbase, &modsize, &off, &sample);
    if (!arr) return 0;

    /* Walking stops at the first entry that fails validation, so a wrong
     * table cannot be searched past its own end. */
    for (int i = 0; i < 4096; ++i) {
        uint64_t mi = rr_u64(arr + (uint64_t)i * 8);
        if (!rr_ok()) break;
        if (!method_entry_ok(mi, modbase, modsize, mn, sizeof mn, NULL, NULL)) break;
        if (strcmp(mn, name) != 0) continue;
        if (hit++ == occurrence) return mi;
    }
    return 0;
}

/* ---- pattern scan (--sigscan) -------------------------------------------- */

static int sig_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Accepts "48 8B ?? E8" and "488B??E8". Returns the byte count, 0 for an empty
 * string, -1 for a malformed token. */
static int sig_parse(const char* s, uint8_t* pat, char* mask, int cap) {
    int n = 0;
    if (!s) return 0;
    while (*s) {
        int hi, lo;
        if (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') { ++s; continue; }
        if (n >= cap) return -1;
        if (*s == '?') {
            pat[n] = 0;
            mask[n] = '?';
            ++n;
            ++s;
            if (*s == '?') ++s;
            continue;
        }
        hi = sig_hexval(s[0]);
        lo = s[1] ? sig_hexval(s[1]) : -1;
        if (hi < 0 || lo < 0) return -1;
        pat[n] = (uint8_t)((hi << 4) | lo);
        mask[n] = 'x';
        ++n;
        s += 2;
    }
    if (n < (int)sizeof(mask) - 1) mask[n] = 0;
    return n;
}

int game_sigscan(const char* pattern, FILE* f) {
    uint8_t pat[256];
    char mask[257];
    uint64_t base = 0, hits[16];
    uint32_t size = 0;
    int len, n, i;

    if (!f || !pattern || !*pattern) return 0;
    len = sig_parse(pattern, pat, mask, (int)sizeof pat);
    if (len <= 0) {
        fprintf(f, "SIGSCAN: pattern needs hex bytes, ?? for a wildcard\n");
        return 0;
    }
    if (!rr_module("GameAssembly.dll", &base, &size) || !size) {
        fprintf(f, "SIGSCAN: GameAssembly.dll not loaded\n");
        return 0;
    }
    fprintf(f, "SIGSCAN len=%d module=0x%llX+0x%X scanning\n", len,
            (unsigned long long)base, size);
    fflush(f);
    n = rr_scan(base, size, pat, mask, hits, 16);
    if (n <= 0) {
        fprintf(f, "SIGSCAN: 0 hits (a wildcard-heavy pattern can read memory the "
                   "driver refuses)\n");
        return 0;
    }
    for (i = 0; i < n && i < 16; ++i)
        fprintf(f, "   abs=0x%llX  GameAssembly+0x%X\n",
                (unsigned long long)hits[i], (unsigned)(hits[i] - base));
    return n;
}

int  game_instance_mode(void) { return 1; }
uint64_t game_world_addr(void) { return g_world; }
int  game_prim_offset(void) { return 0; }
int  game_dict_offset(void) { return 0x10; }
uint64_t game_lens_debug(void) { return g_aim_updater; }

/* Runtime file. */

static void runtime_write_body(FILE* f) {
    fprintf(f, "# runtime cache; delete to force a rescan\n");
    fprintf(f, "class_camera=0x%llX\n", (unsigned long long)g_k_cam);
    fprintf(f, "class_char=0x%llX\n", (unsigned long long)g_k_char);
    fprintf(f, "class_world=0x%llX\n", (unsigned long long)g_k_world);
    fprintf(f, "pid=%u\n", (unsigned)g_rr_pid);
    fprintf(f, "world=0x%llX\n", (unsigned long long)g_world);
    fprintf(f, "camera=0x%llX\n", (unsigned long long)g_cam_obj);
    fprintf(f, "fov_x100=%d\n", (int)(g_fov * 100.0f));
    fprintf(f, "scan_name_lo=0x%llX\n", (unsigned long long)g_name_lo);
    fprintf(f, "scan_name_hi=0x%llX\n", (unsigned long long)g_name_hi);
    fprintf(f, "scan_inst_lo=0x%llX\n", (unsigned long long)g_inst_lo);
    fprintf(f, "scan_inst_hi=0x%llX\n", (unsigned long long)g_inst_hi);
}

/* A stable cache location: a masqueraded copy runs from a temp folder, so the
 * cache beside the exe is lost on every launch and each run pays a cold class
 * scan. Mirroring it under LOCALAPPDATA makes the cache survive. */
static void runtime_alt_path(char* out, size_t n) {
    const char* local = getenv("LOCALAPPDATA");
    out[0] = 0;
    if (!local || !local[0] || n < 32) return;
    char dir[512];
    snprintf(dir, sizeof(dir), "%s\\RobRun", local);
    CreateDirectoryA(dir, NULL);
    snprintf(out, n, "%s\\robrun_runtime.txt", dir);
}

static void runtime_save(void) {
    /* Do not replace a usable runtime cache with a failed discovery result;
     * otherwise the next launch can inherit invalid anchors and narrowed ranges.
     */
    if (!PL(g_world) || !PL(g_k_world)) return;

    /* Only the LOCALAPPDATA copy: a cache beside the game executable is a
     * file EAC can read, and the alt copy already survives restarts. */
    char alt[512];
    runtime_alt_path(alt, sizeof(alt));
    if (!alt[0]) return;
    FILE* f = fopen(alt, "w");
    if (f) { runtime_write_body(f); fclose(f); }
}

static void runtime_load(void) {
    /* Prefer the LOCALAPPDATA copy. A cache left beside the game executable
     * by an older build is only a fallback, never the source of truth. */
    char alt[512] = {0};
    runtime_alt_path(alt, sizeof(alt));
    FILE* f = alt[0] ? fopen(alt, "r") : NULL;
    if (!f) f = fopen(RUNTIME_FILE, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char* nl = strpbrk(line, "\r\n");
        if (nl) *nl = 0;
        if (!line[0] || line[0] == '#') continue;
        char* eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        const char* k = line;
        const char* v = eq + 1;
        if (!strcmp(k, "class_camera")) g_k_cam = strtoull(v, NULL, 0);
        else if (!strcmp(k, "class_char")) g_k_char = strtoull(v, NULL, 0);
        else if (!strcmp(k, "class_world")) g_k_world = strtoull(v, NULL, 0);
        else if (!strcmp(k, "pid")) g_saved_pid = (uint32_t)strtoul(v, NULL, 0);
        else if (!strcmp(k, "world")) g_saved_world = strtoull(v, NULL, 0);
        else if (!strcmp(k, "camera")) g_cam_obj = strtoull(v, NULL, 0);
        else if (!strcmp(k, "fov_x100")) { int _i = atoi(v); g_fov = (float)_i / 100.0f; }
        else if (!strcmp(k, "scan_name_lo")) g_name_lo = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_name_hi")) g_name_hi = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_inst_lo")) g_inst_lo = strtoull(v, NULL, 0);
        else if (!strcmp(k, "scan_inst_hi")) g_inst_hi = strtoull(v, NULL, 0);
    }
    fclose(f);
    if (g_fov < 20.0f || g_fov > 140.0f) g_fov = 60.0f;

    /* If the cached scan found no world, keep candidate classes but discard
     * the failed address-range narrowing so the next scan can search broadly.
     */
    if (!PL(g_k_world) && !PL(g_saved_world)) {
        g_k_world = 0;
        g_saved_world = 0;
        g_saved_pid = 0;
        g_name_lo = g_name_hi = 0;
        g_inst_lo = g_inst_hi = 0;
    }
}

/* Validation. */

static int class_named(uint64_t k, const char* want) {
    if (!PL(k)) return 0;
    char nm[128];
    if (!u_class_name(k, nm, sizeof(nm))) return 0;
    return !_stricmp(nm, want);
}

/* The inventory chain instantiates nested subclasses: a corpse or a crate is
 * CurrentInventoryModel+Loot, whose runtime class name is just "Loot". An
 * exact-name test would reject a perfectly valid object, so walk the class
 * parent chain. `parent` is Il2CppClass+0x58 on this runtime. */
static int class_isa(uint64_t k, const char* want) {
    int depth = 0;
    while (PL(k) && depth++ < 32) {
        if (class_named(k, want)) return 1;
        k = rr_u64(k + U_CLASS_PARENT);
    }
    return 0;
}

static int camera_validate(uint64_t c) {
    if (!PL(c) || !class_named(u_klass(c), "BattleCameraModel")) return 0;
    RR_V3 fwd, pos;
    if (!rr_read(c + RR_OFF_CAM_FWD, &fwd, sizeof(fwd))) return 0;
    if (!rr_read(c + RR_OFF_CAM_POS, &pos, sizeof(pos))) return 0;
    float len = sqrtf(fwd.x * fwd.x + fwd.y * fwd.y + fwd.z * fwd.z);
    if (!(len > 0.9f && len < 1.1f)) return 0;
    if (!isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z)) return 0;
    return 1;
}

/* 1 = plausible, 0 = stale/invalid, -1 = local player unavailable. */
static int camera_near_local(uint64_t c) {
    if (!camera_validate(c)) return 0;
    uint64_t local_tr = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < g_ncache; ++i) {
        if (g_cache[i].local) { local_tr = g_cache[i].tr; break; }
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    float lp[3], cp[3];
    if (!PL(local_tr) || !rr_read(local_tr + RR_OFF_CTM_X, lp, sizeof(lp))) return -1;
    if (!rr_read(c + RR_OFF_CAM_POS, cp, sizeof(cp))) return 0;
    float x = cp[0]-lp[0], y = cp[1]-lp[1], z = cp[2]-lp[2];
    return x*x + y*y + z*z < 30.0f*30.0f;
}

/* Class discovery. */

static int ascii_at(uint64_t ptr, char* out, size_t n) {
    out[0] = 0;
    if (!PL(ptr)) return 0;
    static const size_t tries[] = { 96, 64, 32, 16, 8 };
    char tmp[96];
    int ok = 0;
    for (size_t t = 0; t < sizeof(tries) / sizeof(tries[0]); t++)
        if (rr_read(ptr, tmp, tries[t])) { ok = 1; break; }
    if (!ok) return 0;
    size_t i = 0;
    while (i + 1 < sizeof(tmp) && i + 1 < n && tmp[i]) {
        unsigned char c = (unsigned char)tmp[i];
        if (c < 32 || c > 126) return 0;
        out[i++] = tmp[i];
    }
    out[i] = 0;
    return i > 0;
}

/* UnityPlayer's GOM and native component layout are build-specific. Treat the
 * dump as a hint: bound every walk and verify all managed types and links. */
#define RR_UNITY_GOM_RVA 0x2230768u
typedef struct { uint64_t world, battle, camera, battle_model; } ENTRY_ROOTS;

static uint64_t entry_component(uint64_t object) {
    uint64_t array = rr_u64(object + 0x20);
    int count = rr_i32(object + 0x30);
    if (!PL(array) || count < 1 || count > 256) return 0;
    for (int i = 0; i < count; ++i) {
        uint64_t native = rr_u64(array + (uint64_t)i * 0x10 + 8);
        if (!PL(native)) continue;
        uint64_t handle = rr_u64(native + 0x18) & ~7ULL;
        uint64_t managed = PL(handle) ? rr_u64(handle) : 0;
        if (u_is(managed, "UnityEntry")) return managed;
        managed = rr_u64(native + 0x28);
        if (u_is(managed, "UnityEntry")) return managed;
    }
    return 0;
}

/* Cached GameObjectManager pointer and its dynamic discovery. */
static uint64_t g_gom = 0;

static int gom_node_named(uint64_t gom, unsigned off) {
    uint64_t node = rr_u64(gom + off);
    uint64_t end = rr_u64(gom + off - 8);
    for (int n = 0; n < 4 && PL(node) && node != end; ++n) {
        uint64_t object = rr_u64(node + 0x10);
        char name[64] = {0};
        if (PL(object) && ascii_at(rr_u64(object + 0x50), name, sizeof(name))) return 1;
        uint64_t next = rr_u64(node + 8);
        if (!PL(next) || next == node) break;
        node = next;
    }
    return 0;
}

static int gom_lists_ok(uint64_t gom) {
    return gom_node_named(gom, 0x18) || gom_node_named(gom, 0x28) || gom_node_named(gom, 0x08);
}

static uint64_t find_gom_dynamic(uint64_t module) {
    uint8_t dos[0x40];
    if (!rr_read(module, dos, sizeof(dos))) return 0;
    int32_t e = 0;
    memcpy(&e, dos + 0x3C, 4);
    if (e <= 0 || e > 0x1000) return 0;
    uint16_t nsec = 0, opt = 0;
    rr_read(module + (uint64_t)e + 6, &nsec, 2);
    rr_read(module + (uint64_t)e + 0x14, &opt, 2);
    uint64_t sec = module + (uint64_t)e + 24 + opt;
    static uint8_t buf[0x10000];
    for (int i = 0; i < nsec && i < 96; ++i) {
        uint8_t sh[40];
        if (!rr_read(sec + (uint64_t)i * 40, sh, sizeof(sh))) break;
        uint32_t vsize = 0, vaddr = 0, chars = 0;
        memcpy(&vsize, sh + 8, 4);
        memcpy(&vaddr, sh + 12, 4);
        memcpy(&chars, sh + 36, 4);
        if (!(chars & 0x80000000u)) continue;          /* writable only */
        if (vsize == 0 || vsize > 0x2000000u) continue;
        for (uint64_t off = 0; off + 8 <= vsize; off += sizeof(buf)) {
            size_t n = (size_t)((vsize - off) < sizeof(buf) ? (vsize - off) : sizeof(buf));
            if (!rr_read(module + vaddr + off, buf, n)) continue;
            for (size_t k = 0; k + 8 <= n; k += 8) {
                uint64_t v = 0;
                memcpy(&v, buf + k, 8);
                if (!PL(v) || (v & 7)) continue;
                if (gom_lists_ok(v)) return v;
            }
        }
    }
    return 0;
}

static int entry_roots_gom(ENTRY_ROOTS* roots) {
    uint64_t module = 0; uint32_t size = 0;
    memset(roots, 0, sizeof(*roots));
    if (!rr_module("UnityPlayer.dll", &module, &size)) return 0;

    /* The GameObjectManager global moved with a UnityPlayer update, so the
     * hardcoded RVA can point at unrelated data and the walk silently fails
     * (which sends discovery down the slow heap-scan path). Locate the GOM by
     * validating candidates in UnityPlayer's writable sections instead, and
     * cache the result. */
    if (!PL(g_gom)) {
        uint64_t fixed = (size > RR_UNITY_GOM_RVA + 8) ? rr_u64(module + RR_UNITY_GOM_RVA) : 0;
        if (PL(fixed) && gom_lists_ok(fixed)) g_gom = fixed;
        else g_gom = find_gom_dynamic(module);
    }
    uint64_t gom = g_gom;
    if (!PL(gom)) return 0;
    const unsigned lists[] = { 0x18, 0x28, 0x08 };
    for (unsigned l = 0; l < sizeof(lists)/sizeof(lists[0]); ++l) {
        uint64_t node = rr_u64(gom + lists[l]);
        uint64_t end = rr_u64(gom + lists[l] - 8);
        for (int n = 0; PL(node) && node != end && n < 64; ++n) {
            uint64_t object = rr_u64(node + 0x10);
            char name[64];
            if (PL(object) && ascii_at(rr_u64(object + 0x50), name, sizeof(name)) &&
                !strcmp(name, "UnityEntry")) {
                uint64_t entry = entry_component(object);
                uint64_t game = PL(entry) ? rr_u64(entry + RR_OFF_ENTRY_GAME) : 0;
                uint64_t model = u_is(game, "Game") ? rr_u64(game + RR_OFF_GAME_MODEL) : 0;
                uint64_t battle_model = u_is(model, "GameModel") ? rr_u64(model + RR_OFF_GAME_BATTLE) : 0;
                if (!u_is(battle_model, "BattleModel")) return 0;
                uint64_t battle = rr_u64(battle_model + RR_OFF_BATTLE_ENTITIES);
                uint64_t world = u_is(battle, "BattleEntitiesModel") ? rr_u64(battle + RR_OFF_BATTLE_WORLD) : 0;
                if (!u_is(world, "WorldEntitiesModel")) return 0;
                roots->world = world;
                roots->battle = battle;
                roots->battle_model = battle_model;
                uint64_t camera = rr_u64(battle_model + RR_OFF_BATTLE_CAMERA);
                if (camera_validate(camera)) roots->camera = camera;
                return 1;
            }
            uint64_t next = rr_u64(node + 8);
            if (next == node) break;
            node = next;
        }
    }
    return 0;
}

/* Diagnostic: dump the area around the fixed GameObjectManager RVA and probe
 * whether nearby pointers look like GOM list nodes (managed class GameObject). */
void game_gom_list_diag(FILE* f) {
    if (!f) return;
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) { fprintf(f, "no UnityPlayer\n"); return; }
    static const unsigned rvas[2] = { 0x22309A0u, 0x22309A8u };
    for (int r = 0; r < 2; ++r) {
        uint64_t g = rr_u64(up + rvas[r]);
        fprintf(f, "manager[0x%X]=0x%llX\n", rvas[r], (unsigned long long)g);
        if (!PL(g)) continue;
        uint8_t hdr[0x60];
        if (!rr_read(g, hdr, sizeof(hdr))) { fprintf(f, " manager read failed\n"); continue; }
        for (int o = 0; o < 0x60; o += 8) {
            uint64_t v = 0;
            memcpy(&v, hdr + o, 8);
            fprintf(f, " m[%02X]=0x%llX", o, (unsigned long long)v);
            if (PL(v) && (v & 7) == 0) {
                char cn[96] = {0};
                uint64_t cls = rr_u64(v);
                if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
                fprintf(f, " class='%s'", cn);
            }
            fputc('\n', f);
        }
        uint64_t data = rr_u64(g + 0x18);
        fprintf(f, " data=0x%llX\n", (unsigned long long)data);
        if (!PL(data)) continue;
        for (int i = 0; i < 8; ++i) {
            uint64_t obj = rr_u64(data + (uint64_t)i * 8);
            char cn[96] = {0}, nm[64] = {0};
            uint64_t cls = PL(obj) ? rr_u64(obj) : 0;
            if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
            if (PL(obj)) ascii_at(rr_u64(obj + 0x50), nm, sizeof(nm));
            fprintf(f, "  elem[%d]=0x%llX class='%s' name='%s'\n", i,
                    (unsigned long long)obj, cn, nm);
        }
    }
}

/* The root at UnityPlayer+0x2230768 is a hash table from a type key to a
 * circular list of instances: [root] = entries, [root+8] = mask, entry stride
 * 0x18 with key at +8 and list sentinel at +0x10; a node has next at +8 and the
 * object at +0x10. Enumerating it finds a class instance without the
 * GameObjectManager and without calling engine code. */
static uint64_t typeinfo_find(const char* want, FILE* f) {
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) return 0;
    uint64_t root = rr_u64(up + 0x2230768ULL);
    if (!PL(root)) return 0;
    uint64_t entries = rr_u64(root);
    uint32_t mask = rr_u32(root + 8);
    if (f) fprintf(f, "typeinfo root=0x%llX entries=0x%llX mask=0x%X\n",
                   (unsigned long long)root, (unsigned long long)entries, mask);
    if (!PL(entries) || mask == 0 || mask > 0x40000) return 0;
    uint64_t cap = (uint64_t)mask + 1;
    uint64_t bytes = cap * 0x18ULL;
    static uint8_t buf[0x10000];
    int checked = 0;
    for (uint64_t off = 0; off < bytes; off += sizeof(buf)) {
        size_t n = (size_t)((bytes - off) < sizeof(buf) ? (bytes - off) : sizeof(buf));
        n -= n % 0x18;
        if (n < 0x18) break;
        if (!rr_read(entries + off, buf, n)) continue;
        for (size_t i = 0; i + 0x18 <= n; i += 0x18) {
            uint32_t key = 0;
            memcpy(&key, buf + i + 8, 4);
            if (key == 0xFFFFFFFFu) continue;
            uint64_t value = 0;
            memcpy(&value, buf + i + 0x10, 8);
            if (!PL(value)) continue;
            uint64_t node = rr_u64(value + 8);
            if (!PL(node) || node == value) continue;
            for (int step = 0; step < 64 && PL(node) && node != value; ++step) {
                uint64_t payload = rr_u64(node + 0x10);
                if (PL(payload)) {
                    uint64_t cls = rr_u64(payload);
                    char cn[96] = {0};
                    if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
                    if (f && checked <= 40) {
                        char nm[64] = {0};
                        ascii_at(rr_u64(payload + 0x50), nm, sizeof(nm));
                        fprintf(f, "  entry key=%u payload=0x%llX class='%s' name='%s'\n",
                                key, (unsigned long long)payload, cn, nm);
                    }
                    ++checked;
                    if (PL(cls) && class_named(cls, want)) {
                        if (f) fprintf(f, "typeinfo hit key=%u sentinel=0x%llX object=0x%llX\n",
                                       key, (unsigned long long)value,
                                       (unsigned long long)payload);
                        return payload;
                    }
                }
                uint64_t next = rr_u64(node + 8);
                if (!PL(next) || next == node) break;
                node = next;
            }
        }
    }
    if (f) fprintf(f, "typeinfo no hit for '%s' (%d payloads checked)\n", want, checked);
    return 0;
}

static uint64_t typeinfo_find_named(const char* want, FILE* f) {
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) return 0;
    uint64_t root = rr_u64(up + 0x2230768ULL);
    if (!PL(root)) return 0;
    uint64_t entries = rr_u64(root);
    uint32_t mask = rr_u32(root + 8);
    if (!PL(entries) || mask == 0 || mask > 0x40000) return 0;
    uint64_t cap = (uint64_t)mask + 1;
    uint64_t bytes = cap * 0x18ULL;
    static uint8_t buf[0x10000];
    for (uint64_t off = 0; off < bytes; off += sizeof(buf)) {
        size_t n = (size_t)((bytes - off) < sizeof(buf) ? (bytes - off) : sizeof(buf));
        n -= n % 0x18;
        if (n < 0x18) break;
        if (!rr_read(entries + off, buf, n)) continue;
        for (size_t i = 0; i + 0x18 <= n; i += 0x18) {
            uint32_t key = 0;
            memcpy(&key, buf + i + 8, 4);
            if (key == 0xFFFFFFFFu) continue;
            uint64_t value = 0;
            memcpy(&value, buf + i + 0x10, 8);
            if (!PL(value)) continue;
            uint64_t node = rr_u64(value + 8);
            for (int step = 0; step < 64 && PL(node) && node != value; ++step) {
                uint64_t payload = rr_u64(node + 0x10);
                if (PL(payload)) {
                    char nm[64] = {0};
                    if (ascii_at(rr_u64(payload + 0x50), nm, sizeof(nm)) &&
                        strstr(nm, want)) {
                        if (f) fprintf(f, "named hit key=%u payload=0x%llX name='%s'\n",
                                       key, (unsigned long long)payload, nm);
                        return payload;
                    }
                }
                uint64_t next = rr_u64(node + 8);
                if (!PL(next) || next == node) break;
                node = next;
            }
        }
    }
    return 0;
}

void game_objlist_diag(FILE* f) {
    if (!f) return;
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) { fprintf(f, "no UnityPlayer\n"); return; }
    uint64_t root = rr_u64(up + 0x2230768ULL);
    if (!PL(root)) { fprintf(f, "no root\n"); return; }
    uint64_t entries = rr_u64(root);
    uint32_t mask = rr_u32(root + 8);
    fprintf(f, "root=0x%llX entries=0x%llX mask=0x%X\n",
            (unsigned long long)root, (unsigned long long)entries, mask);
    if (!PL(entries) || mask == 0 || mask > 0x40000) return;
    uint64_t cap = (uint64_t)mask + 1;
    uint64_t bytes = cap * 0x18ULL;
    static uint8_t buf[0x10000];
    int lines = 0;
    for (uint64_t off = 0; off < bytes && lines < 20000; off += sizeof(buf)) {
        size_t n = (size_t)((bytes - off) < sizeof(buf) ? (bytes - off) : sizeof(buf));
        n -= n % 0x18;
        if (n < 0x18) break;
        if (!rr_read(entries + off, buf, n)) continue;
        for (size_t i = 0; i + 0x18 <= n && lines < 20000; i += 0x18) {
            uint32_t key = 0;
            memcpy(&key, buf + i + 8, 4);
            if (key == 0xFFFFFFFFu) continue;
            uint64_t value = 0;
            memcpy(&value, buf + i + 0x10, 8);
            if (!PL(value)) continue;
            uint64_t node = rr_u64(value + 8);
            for (int step = 0; step < 64 && PL(node) && node != value && lines < 20000; ++step) {
                uint64_t payload = rr_u64(node + 0x10);
                if (PL(payload)) {
                    char nm[64] = {0}, cn[96] = {0};
                    ascii_at(rr_u64(payload + 0x50), nm, sizeof(nm));
                    uint64_t cls = rr_u64(payload);
                    if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
                    fprintf(f, "key=%u obj=0x%llX class='%s' name='%s'\n",
                            key, (unsigned long long)payload, cn, nm);
                    ++lines;
                }
                uint64_t next = rr_u64(node + 8);
                if (!PL(next) || next == node) break;
                node = next;
            }
        }
    }
    fprintf(f, "total %d\n", lines);
}

static uint64_t resolve_named_class(const char* name, const char* field);
static uint64_t find_instance_of(uint64_t klass, unsigned want_off,
                                 const char* want_field_class);
static uint64_t gom_entry(void);

void game_chain_diag(FILE* f) {
    if (!f) return;
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) { fprintf(f, "no UnityPlayer\n"); return; }
    find_heap_regions();
    fprintf(f, "regions enumerated\n");
    uint64_t root = rr_u64(up + 0x2230768ULL);
    fprintf(f, "root=0x%llX\n", (unsigned long long)root);
    fprintf(f, "gom_entry=0x%llX\n", (unsigned long long)gom_entry());
    if (!PL(root)) return;
    uint64_t ue = typeinfo_find("UnityEntry", f);
    if (!PL(ue)) {
        uint64_t named = typeinfo_find_named("UnityEntry", f);
        if (PL(named)) fprintf(f, "named UnityEntry object=0x%llX\n",
                               (unsigned long long)named);
        uint64_t klass = resolve_named_class("UnityEntry", "_game");
        fprintf(f, "resolved UnityEntry class=0x%llX\n", (unsigned long long)klass);
        if (PL(klass)) {
            uint64_t inst = find_instance_of(klass, 0x28, "Game");
            fprintf(f, "scanned UnityEntry instance=0x%llX\n", (unsigned long long)inst);
            if (PL(inst)) {
                uint64_t game = rr_u64(inst + 0x28);
                uint64_t model = 0;
                for (int offi = 0; offi < 2 && !PL(model); ++offi) {
                    unsigned off = offi ? 0xD8u : 0xD0u;
                    uint64_t cand = PL(game) ? rr_u64(game + off) : 0;
                    if (PL(cand) && class_named(rr_u64(cand), "GameModel")) model = cand;
                }
                uint64_t bm = PL(model) ? rr_u64(model + 0x10ULL) : 0;
                uint64_t be = PL(bm) ? rr_u64(bm + 0x90ULL) : 0;
                uint64_t w1 = PL(be) ? rr_u64(be + 0x60ULL) : 0;
                uint64_t w2 = PL(bm) ? rr_u64(bm + RR_OFF_BATTLE_WORLD_B) : 0;
                char cm[128] = {0}, cb[128] = {0}, ce[128] = {0};
                char cw1[128] = {0}, cw2[128] = {0};
                if (PL(model)) u_class_name(rr_u64(model), cm, sizeof(cm));
                if (PL(bm)) u_class_name(rr_u64(bm), cb, sizeof(cb));
                if (PL(be)) u_class_name(rr_u64(be), ce, sizeof(ce));
                if (PL(w1)) u_class_name(rr_u64(w1), cw1, sizeof(cw1));
                if (PL(w2)) u_class_name(rr_u64(w2), cw2, sizeof(cw2));
                fprintf(f, "class chain game=0x%llX model=0x%llX '%s' bm=0x%llX '%s' "
                           "be=0x%llX '%s' w60=0x%llX '%s' w510=0x%llX '%s'\n",
                        (unsigned long long)game, (unsigned long long)model, cm,
                        (unsigned long long)bm, cb, (unsigned long long)be, ce,
                        (unsigned long long)w1, cw1, (unsigned long long)w2, cw2);
                if (PL(w1) && class_named(rr_u64(w1), "WorldEntitiesModel"))
                    fprintf(f, "CHAIN OK world=0x%llX (be+0x60)\n", (unsigned long long)w1);
                else if (PL(w2) && class_named(rr_u64(w2), "WorldEntitiesModel"))
                    fprintf(f, "CHAIN OK world=0x%llX (bm+0x518)\n", (unsigned long long)w2);
            }
        }
    }
    if (PL(ue)) {
        uint64_t game = rr_u64(ue + RR_OFF_ENTRY_GAME);
        uint64_t model = PL(game) ? rr_u64(game + RR_OFF_GAME_MODEL) : 0;
        uint64_t bm = PL(model) ? rr_u64(model + RR_OFF_GAME_BATTLE) : 0;
        uint64_t be = PL(bm) ? rr_u64(bm + RR_OFF_BATTLE_ENTITIES) : 0;
        uint64_t w1 = PL(be) ? rr_u64(be + RR_OFF_BATTLE_WORLD) : 0;
        uint64_t w2 = PL(bm) ? rr_u64(bm + RR_OFF_BATTLE_WORLD_B) : 0;
        char cm[128] = {0}, cb[128] = {0}, ce[128] = {0}, cw1[128] = {0}, cw2[128] = {0};
        if (PL(model)) u_class_name(rr_u64(model), cm, sizeof(cm));
        if (PL(bm)) u_class_name(rr_u64(bm), cb, sizeof(cb));
        if (PL(be)) u_class_name(rr_u64(be), ce, sizeof(ce));
        if (PL(w1)) u_class_name(rr_u64(w1), cw1, sizeof(cw1));
        if (PL(w2)) u_class_name(rr_u64(w2), cw2, sizeof(cw2));
        fprintf(f, "chain ue=0x%llX game=0x%llX model=0x%llX '%s' bm=0x%llX '%s' "
                   "be=0x%llX '%s' w60=0x%llX '%s' w510=0x%llX '%s'\n",
                (unsigned long long)ue, (unsigned long long)game,
                (unsigned long long)model, cm, (unsigned long long)bm, cb,
                (unsigned long long)be, ce, (unsigned long long)w1, cw1,
                (unsigned long long)w2, cw2);
    }
    uint64_t cand[2] = { rr_u64(root + 0xD0ULL), rr_u64(root + 0xD8ULL) };
    for (int i = 0; i < 2; ++i) {
        uint64_t g = cand[i];
        char nm[128] = {0};
        if (PL(g)) u_class_name(rr_u64(g), nm, sizeof(nm));
        fprintf(f, "cand%d=0x%llX class='%s'\n", i, (unsigned long long)g, nm);
        if (!PL(g)) continue;
        uint64_t model = 0;
        if (!strcmp(nm, "Game")) model = rr_u64(g + 0xD8ULL);
        else model = g;
        char mm[128] = {0};
        if (PL(model)) u_class_name(rr_u64(model), mm, sizeof(mm));
        fprintf(f, "  model=0x%llX '%s'\n", (unsigned long long)model, mm);
        if (!PL(model)) continue;
        uint64_t battle = rr_u64(model + 0x10ULL);
        char bm[128] = {0};
        if (PL(battle)) u_class_name(rr_u64(battle), bm, sizeof(bm));
        uint64_t be = PL(battle) ? rr_u64(battle + 0x90ULL) : 0;
        char ben[128] = {0};
        if (PL(be)) u_class_name(rr_u64(be), ben, sizeof(ben));
        uint64_t w1 = PL(be) ? rr_u64(be + 0x60ULL) : 0;
        uint64_t w2 = PL(battle) ? rr_u64(battle + RR_OFF_BATTLE_WORLD_B) : 0;
        char nw1[128] = {0}, nw2[128] = {0};
        if (PL(w1)) u_class_name(rr_u64(w1), nw1, sizeof(nw1));
        if (PL(w2)) u_class_name(rr_u64(w2), nw2, sizeof(nw2));
        fprintf(f, "  battle=0x%llX '%s' be=0x%llX '%s' w60=0x%llX '%s' w510=0x%llX '%s'\n",
                (unsigned long long)battle, bm, (unsigned long long)be, ben,
                (unsigned long long)w1, nw1, (unsigned long long)w2, nw2);
    }
}

void game_gom_diag(FILE* f) {
    if (!f) return;
    uint64_t module = 0; uint32_t size = 0;
    if (!rr_module("UnityPlayer.dll", &module, &size)) { fprintf(f, "no UnityPlayer\n"); return; }
    fprintf(f, "module=0x%llX size=0x%X fixed_rva=0x%X\n",
            (unsigned long long)module, size, RR_UNITY_GOM_RVA);
    uint64_t center = module + RR_UNITY_GOM_RVA;
    uint64_t base = center - 0x100;
    uint8_t raw[0x200];
    if (!rr_read(base, raw, sizeof(raw))) { fprintf(f, "read failed\n"); return; }
    for (int i = 0; i < (int)(0x200 / 8); ++i) {
        uint64_t v = 0;
        memcpy(&v, raw + i * 8, 8);
        uint64_t addr = base + (uint64_t)i * 8;
        fprintf(f, "[%+04llX] 0x%016llX", (long long)(addr - center), (unsigned long long)v);
        if (PL(v) && (v & 7) == 0) {
            uint64_t obj = rr_u64(v + 0x10);
            char nm[96] = {0};
            uint64_t cls = PL(obj) ? rr_u64(obj) : 0;
            if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
            fprintf(f, "  obj=0x%llX class='%s'", (unsigned long long)obj, nm);
            if (nm[0] && !strcmp(nm, "GameObject")) {
                for (int off = 0x48; off <= 0x60; off += 8) {
                    uint64_t s = rr_u64(obj + off);
                    char txt[64] = {0};
                    if (PL(s) && u_string(s, txt, sizeof(txt)) > 0)
                        fprintf(f, " name@%X='%s'", off, txt);
                }
            }
        }
        fputc('\n', f);
    }

    /* The .data global at the fixed RVA may still point at the manager even if
     * the RVA shifted: dump the pointed-to structure and probe each qword as a
     * possible intrusive-list node. */
    uint64_t gom = rr_u64(module + RR_UNITY_GOM_RVA);
    fprintf(f, "gom_ptr=0x%llX\n", (unsigned long long)gom);
    if (PL(gom)) {
        uint8_t g[0x100];
        if (rr_read(gom, g, sizeof(g))) {
            for (int i = 0; i < (int)(sizeof(g) / 8); ++i) {
                uint64_t v = 0;
                memcpy(&v, g + i * 8, 8);
                fprintf(f, "  gom[%+03X] 0x%016llX", i * 8, (unsigned long long)v);
                if (PL(v) && (v & 7) == 0) {
                    uint64_t obj = rr_u64(v + 0x10);
                    char nm[96] = {0};
                    uint64_t cls = PL(obj) ? rr_u64(obj) : 0;
                    if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                    fprintf(f, "  node_obj=0x%llX class='%s'",
                            (unsigned long long)obj, nm);
                    if (nm[0] && !strcmp(nm, "GameObject")) {
                        for (int off = 0x40; off <= 0x68; off += 8) {
                            uint64_t s = rr_u64(obj + off);
                            char txt[64] = {0};
                            if (PL(s) && u_string(s, txt, sizeof(txt)) > 0)
                                fprintf(f, " name@%X='%s'", off, txt);
                        }
                    }
                }
                fputc('\n', f);
            }
        }

        uint64_t nodes[4] = { rr_u64(gom + 0x18), rr_u64(gom + 0x20),
                              rr_u64(gom + 0x30), rr_u64(gom + 0x60) };
        for (int ni = 0; ni < 4; ++ni) {
            uint64_t nd = nodes[ni];
            if (!PL(nd)) continue;
            uint8_t nb[0x40];
            if (!rr_read(nd, nb, sizeof(nb))) continue;
            fprintf(f, "node[0x%llX]:\n", (unsigned long long)nd);
            for (int i = 0; i < 8; ++i) {
                uint64_t w = 0;
                memcpy(&w, nb + i * 8, 8);
                char cn[96] = {0};
                if (PL(w)) {
                    uint64_t cls = rr_u64(w);
                    if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
                }
                fprintf(f, "   [%02X] 0x%016llX class='%s'\n", i * 8,
                        (unsigned long long)w, cn);
            }
        }

        /* Validate statically-ranked writable globals as GameObject managers: a
         * candidate pointer whose structure holds a list whose node points at an
         * object of managed class GameObject. */
        FILE* cands = fopen("gomcands.txt", "r");
        if (cands) {
            char line[64];
            while (fgets(line, sizeof(line), cands)) {
                unsigned long long rva = strtoull(line, NULL, 0);
                if (!rva) continue;
                uint64_t v = rr_u64(module + rva);
                if (!PL(v) || (v & 7)) continue;
                uint8_t hdr[0x60];
                if (!rr_read(v, hdr, sizeof(hdr))) continue;
                for (int o = 0; o < 0x60; o += 8) {
                    uint64_t head = 0;
                    memcpy(&head, hdr + o, 8);
                    if (!PL(head) || (head & 7)) continue;
                    uint8_t nb[0x30];
                    if (!rr_read(head, nb, sizeof(nb))) continue;
                    for (int x = 0; x < 0x30; x += 8) {
                        uint64_t obj = 0;
                        memcpy(&obj, nb + x, 8);
                        if (!PL(obj) || (obj & 7)) continue;
                        uint64_t cls = rr_u64(obj);
                        char nm[96] = {0};
                        if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                        if (nm[0] && !strcmp(nm, "GameObject"))
                            fprintf(f, "HIT rva=0x%llX gom=0x%llX list_off=%X node=0x%llX obj_off=%X obj=0x%llX\n",
                                    rva, (unsigned long long)v, o,
                                    (unsigned long long)head, x, (unsigned long long)obj);
                    }
                }
            }
            fclose(cands);
        }

        /* Walk the strongest candidate list and try to read GameObject names,
         * which reveals the node->object and name offsets. */
        {
            uint64_t v = rr_u64(module + 0x22309A0);
            if (PL(v)) {
                fprintf(f, "walk gom=0x%llX\n", (unsigned long long)v);
                uint64_t node = rr_u64(v + 0x18);
                for (int k = 0; k < 64 && PL(node); ++k) {
                    uint8_t nb[0x30];
                    if (!rr_read(node, nb, sizeof(nb))) break;
                    uint64_t obj = 0;
                    memcpy(&obj, nb + 0x20, 8);
                    char nm[96] = {0};
                    if (PL(obj)) {
                        uint64_t cls = rr_u64(obj);
                        if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                    }
                    fprintf(f, " walk[%d] node=0x%llX obj=0x%llX class='%s'",
                            k, (unsigned long long)node, (unsigned long long)obj, nm);
                    if (PL(obj)) {
                        for (int off = 0x40; off <= 0x70; off += 8) {
                            uint64_t s = rr_u64(obj + off);
                            char txt[64] = {0};
                            if (PL(s) && u_string(s, txt, sizeof(txt)) > 0)
                                fprintf(f, " name@%X='%s'", off, txt);
                        }
                    }
                    fputc('\n', f);
                    uint64_t next = 0;
                    memcpy(&next, nb, 8);
                    if (!PL(next) || next == node) memcpy(&next, nb + 8, 8);
                    if (!PL(next) || next == node) break;
                    node = next;
                }
            }
        }

        /* Direct root chain from the supplied header:
         * GOM/Root + 0xD0 (or 0xD8) -> GameModel -> +0x10 BattleModel
         * -> +0x90 BattleEntities -> +0x60 (or BattleModel +0x518) World.
         * Try both modules: the offset may be a GameAssembly RVA. */
        {
            uint64_t ga = 0; uint32_t gasz = 0;
            rr_module("GameAssembly.dll", &ga, &gasz);
            uint64_t roots[2] = { PL(ga) ? rr_u64(ga + 0x2230768ULL) : 0,
                                  rr_u64(module + 0x2230768ULL) };
            const char* names[2] = { "GameAssembly", "UnityPlayer" };
            for (int r = 0; r < 2; ++r) {
                uint64_t root = roots[r];
                fprintf(f, "chain[%s] root=0x%llX\n", names[r], (unsigned long long)root);
                if (!PL(root)) continue;
                for (int a = 0; a < 2; ++a) {
                    uint64_t gm = rr_u64(root + (a ? 0xD8ULL : 0xD0ULL));
                    char nm[96] = {0};
                    if (PL(gm)) u_class_name(rr_u64(gm), nm, sizeof(nm));
                    fprintf(f, "  A%d gm=0x%llX class='%s'\n", a,
                            (unsigned long long)gm, nm);
                    if (!PL(gm)) continue;
                    uint64_t bm = rr_u64(gm + 0x10);
                    char nb[96] = {0};
                    if (PL(bm)) u_class_name(rr_u64(bm), nb, sizeof(nb));
                    uint64_t be = PL(bm) ? rr_u64(bm + 0x90) : 0;
                    char ne[96] = {0};
                    if (PL(be)) u_class_name(rr_u64(be), ne, sizeof(ne));
                    uint64_t w1 = PL(be) ? rr_u64(be + 0x60) : 0;
                    uint64_t w2 = PL(bm) ? rr_u64(bm + RR_OFF_BATTLE_WORLD_B) : 0;
                    char nw1[96] = {0}, nw2[96] = {0};
                    if (PL(w1)) u_class_name(rr_u64(w1), nw1, sizeof(nw1));
                    if (PL(w2)) u_class_name(rr_u64(w2), nw2, sizeof(nw2));
                    fprintf(f, "    bm=0x%llX '%s' be=0x%llX '%s' w60=0x%llX '%s' w510=0x%llX '%s'\n",
                            (unsigned long long)bm, nb, (unsigned long long)be, ne,
                            (unsigned long long)w1, nw1, (unsigned long long)w2, nw2);
                }
            }
        }

        /* Focused layout probe: walk the two GOM candidates assuming the object
         * pointer is at node+0x20, then try the UnityEntry component chain. */
        {
            static const unsigned rvas[2] = { 0x22309A0u, 0x22309A8u };
            for (int ri = 0; ri < 2; ++ri) {
                uint64_t g = rr_u64(module + rvas[ri]);
                fprintf(f, "probe rva=0x%X g=0x%llX\n", rvas[ri], (unsigned long long)g);
                if (!PL(g)) continue;
                uint64_t node = rr_u64(g + 0x18);
                fprintf(f, "  head=0x%llX\n", (unsigned long long)node);
                for (int k = 0; k < 8 && PL(node) && (node & 7) == 0; ++k) {
                    uint8_t nb[0x40];
                    if (!rr_read(node, nb, sizeof(nb))) break;
                    uint64_t obj = 0;
                    memcpy(&obj, nb + 0x20, 8);
                    char cn[96] = {0};
                    if (PL(obj)) {
                        uint64_t cls = rr_u64(obj);
                        if (PL(cls)) u_class_name(cls, cn, sizeof(cn));
                    }
                    fprintf(f, "   n%d node=0x%llX obj=0x%llX '%s'",
                            k, (unsigned long long)node, (unsigned long long)obj, cn);
                    if (PL(obj)) {
                        char an[64] = {0};
                        if (ascii_at(rr_u64(obj + 0x50), an, sizeof(an)))
                            fprintf(f, " native50='%s'", an);
                        uint64_t ue = entry_component(obj);
                        fprintf(f, " entry=0x%llX", (unsigned long long)ue);
                        if (PL(ue)) {
                            uint64_t game = rr_u64(ue + RR_OFF_ENTRY_GAME);
                            uint64_t model = PL(game) ? rr_u64(game + RR_OFF_GAME_MODEL) : 0;
                            uint64_t bm = PL(model) ? rr_u64(model + RR_OFF_GAME_BATTLE) : 0;
                            uint64_t be = PL(bm) ? rr_u64(bm + RR_OFF_BATTLE_ENTITIES) : 0;
                            uint64_t world = PL(be) ? rr_u64(be + RR_OFF_BATTLE_WORLD) : 0;
                            char w[96] = {0};
                            if (PL(world)) u_class_name(rr_u64(world), w, sizeof(w));
                            fprintf(f, " game=0x%llX model=0x%llX bm=0x%llX be=0x%llX world=0x%llX '%s'",
                                    (unsigned long long)game, (unsigned long long)model,
                                    (unsigned long long)bm, (unsigned long long)be,
                                    (unsigned long long)world, w);
                        }
                    }
                    fputc('\n', f);
                    uint64_t next = 0;
                    memcpy(&next, nb + 8, 8);
                    if (!PL(next) || next == node) memcpy(&next, nb + 0x10, 8);
                    if (!PL(next) || next == node) break;
                    node = next;
                }
            }
        }

        /* Layout probe: which node qword points to another node, and what the
         * GameObject's component container looks like. */
        {
            uint64_t g = rr_u64(module + 0x22309A0u);
            uint64_t head = PL(g) ? rr_u64(g + 0x18) : 0;
            fprintf(f, "walkprobe g=0x%llX head=0x%llX\n",
                    (unsigned long long)g, (unsigned long long)head);
            uint8_t nb[0x40];
            if (PL(head) && rr_read(head, nb, sizeof(nb))) {
                for (int o = 0; o < 0x40; o += 8) {
                    uint64_t w = 0;
                    memcpy(&w, nb + o, 8);
                    fprintf(f, " nb[%02X]=0x%016llX", o, (unsigned long long)w);
                    if (PL(w) && (w & 7) == 0) {
                        uint64_t obj = rr_u64(w + 0x20);
                        char nm[96] = {0};
                        if (PL(obj)) {
                            uint64_t cls = rr_u64(obj);
                            if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                        }
                        if (nm[0] && !strcmp(nm, "GameObject"))
                            fprintf(f, " NODE obj=0x%llX", (unsigned long long)obj);
                    }
                    fputc('\n', f);
                }
                uint64_t obj = 0;
                memcpy(&obj, nb + 0x20, 8);
                if (PL(obj)) {
                    fprintf(f, "object 0x%llX ptr fields:\n", (unsigned long long)obj);
                    uint8_t ob[0x90];
                    if (rr_read(obj, ob, sizeof(ob))) {
                        for (int o = 0; o < 0x90; o += 8) {
                            uint64_t w = 0;
                            memcpy(&w, ob + o, 8);
                            if (!PL(w) || (w & 7)) continue;
                            char nm[96] = {0};
                            uint64_t cls = rr_u64(w);
                            if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                            fprintf(f, " obj[%02X]=0x%llX class='%s'",
                                    o, (unsigned long long)w, nm);
                            int cnt = rr_i32(w + 0x18);
                            uint64_t items = rr_u64(w + 0x10);
                            if (cnt > 0 && cnt < 64 && PL(items)) {
                                fprintf(f, " list cnt=%d", cnt);
                                for (int k = 0; k < 3 && k < cnt; ++k) {
                                    uint64_t it = rr_u64(items + 0x20 + (uint64_t)k * 8);
                                    char inm[96] = {0};
                                    uint64_t ic = PL(it) ? rr_u64(it) : 0;
                                    if (PL(ic)) u_class_name(ic, inm, sizeof(inm));
                                    fprintf(f, " [%d]0x%llX '%s'", k,
                                            (unsigned long long)it, inm);
                                }
                            }
                            int alen = rr_i32(w + 0x18);
                            uint64_t adata = rr_u64(w + 0x20);
                            if (alen > 0 && alen < 64 && PL(adata)) {
                                fprintf(f, " array len=%d", alen);
                                for (int k = 0; k < 3 && k < alen; ++k) {
                                    uint64_t it = rr_u64(adata + (uint64_t)k * 8);
                                    char inm[96] = {0};
                                    uint64_t ic = PL(it) ? rr_u64(it) : 0;
                                    if (PL(ic)) u_class_name(ic, inm, sizeof(inm));
                                    fprintf(f, " [%d]0x%llX '%s'", k,
                                            (unsigned long long)it, inm);
                                }
                            }
                            fputc('\n', f);
                        }
                    }
                }
            }
        }

        /* Walk the list with the discovered node layout (next at +0x00,
         * GameObject at +0x20) and print names to locate UnityEntry. */
        {
            uint64_t g = rr_u64(module + 0x22309A0u);
            uint64_t node = PL(g) ? rr_u64(g + 0x18) : 0;
            fprintf(f, "listwalk g=0x%llX\n", (unsigned long long)g);
            for (int k = 0; k < 32 && PL(node) && (node & 7) == 0; ++k) {
                uint8_t nb[0x40];
                if (!rr_read(node, nb, sizeof(nb))) break;
                uint64_t obj = 0;
                memcpy(&obj, nb + 0x20, 8);
                char nm[64] = {0}, s18[64] = {0}, s38[64] = {0};
                if (PL(obj)) {
                    ascii_at(rr_u64(obj + 0x50), nm, sizeof(nm));
                    uint64_t s = rr_u64(obj + 0x18);
                    if (PL(s)) u_string(s, s18, sizeof(s18));
                    s = rr_u64(obj + 0x38);
                    if (PL(s)) u_string(s, s38, sizeof(s38));
                }
                fprintf(f, " n%d node=0x%llX obj=0x%llX name='%s' s18='%s' s38='%s'\n",
                        k, (unsigned long long)node, (unsigned long long)obj, nm, s18, s38);
                uint64_t next = 0;
                memcpy(&next, nb, 8);
                if (!PL(next) || next == node) break;
                node = next;
            }
        }

        /* Brute-force the list layout over high-vote globals: require a run of
         * consecutive managed GameObjects with a printable native name. */
        {
            static const unsigned cand[15] = {
                0x2230758u, 0x2230760u, 0x2230768u, 0x2230D80u, 0x2230E08u,
                0x2231B50u, 0x2231BA0u, 0x2254010u, 0x21D85B0u, 0x2152AE0u,
                0x212D1C0u, 0x21DDE50u, 0x22309A0u, 0x22309A8u, 0x2136600u
            };
            static const int nexts[4] = { 0x00, 0x08, 0x10, 0x18 };
            static const int objs[5]  = { 0x08, 0x10, 0x18, 0x20, 0x28 };
            for (int ci = 0; ci < 15; ++ci) {
                uint64_t g = rr_u64(module + cand[ci]);
                if (!PL(g) || (g & 7)) continue;
                for (int lo = 0; lo <= 0x40; lo += 8) {
                    uint64_t head = rr_u64(g + lo);
                    if (!PL(head) || (head & 7)) continue;
                    for (int ni = 0; ni < 4; ++ni) {
                        for (int oi = 0; oi < 5; ++oi) {
                            uint64_t node = head;
                            int ok = 0;
                            char firstName[64] = {0};
                            for (int k = 0; k < 4; ++k) {
                                uint8_t nb[0x30];
                                if (!PL(node) || (node & 7) || !rr_read(node, nb, sizeof(nb))) break;
                                uint64_t obj = 0;
                                memcpy(&obj, nb + objs[oi], 8);
                                if (!PL(obj)) break;
                                char nm[96] = {0};
                                uint64_t cls = rr_u64(obj);
                                if (PL(cls)) u_class_name(cls, nm, sizeof(nm));
                                if (strcmp(nm, "GameObject")) break;
                                char native[64] = {0};
                                if (!ascii_at(rr_u64(obj + 0x50), native, sizeof(native))) break;
                                if (k == 0) snprintf(firstName, sizeof(firstName), "%s", native);
                                ++ok;
                                uint64_t nx = 0;
                                memcpy(&nx, nb + nexts[ni], 8);
                                if (!PL(nx) || nx == node) break;
                                node = nx;
                            }
                            if (ok >= 4)
                                fprintf(f, "HITLAYOUT g_rva=0x%X g=0x%llX list=%X next=%X obj=%X first='%s'\n",
                                        cand[ci], (unsigned long long)g, lo,
                                        nexts[ni], objs[oi], firstName);
                        }
                    }
                }
            }
        }
    }
}

static int entry_roots_class(ENTRY_ROOTS* roots);   /* defined below */

/* Entry discovery: the native GameObjectManager walk first, then the managed
 * UnityEntry singleton chain (class scan + one instance scan), which does not
 * depend on the engine's native manager layout. */
static int entry_roots(ENTRY_ROOTS* roots) {
    if (entry_roots_class(roots)) return 1;
    memset(roots, 0, sizeof(*roots));
    return entry_roots_gom(roots);
}

int game_entry_probe(uint64_t* world, uint64_t* battle, uint64_t* camera) {
    ENTRY_ROOTS roots;
    int ok = entry_roots(&roots);
    if (world) *world = roots.world;
    if (battle) *battle = roots.battle;
    if (camera) *camera = roots.camera;
    return ok;
}

static int class_plausible(uint64_t k, const char* want) {
    /* Do not require an image or namespace string: valid global-namespace
     * classes may lack them. Check the class name here and validate discovered
     * instances separately.
     */
    if (!PL(k)) return 0;
    return class_named(k, want);
}

static int find_names(const char* name, uint64_t* out, int max) {
    size_t len = strlen(name);
    uint8_t pat[128];
    if (len + 2 > sizeof(pat) || max <= 0) return 0;
    pat[0] = 0;
    memcpy(pat + 1, name, len);
    pat[len + 1] = 0;
    size_t plen = len + 2;

    static uint8_t buf[0x10000];
    static uint8_t win[0x10000 + 128];
    size_t winlen = 0;
    int found = 0;
    for (uint64_t a = g_name_lo; a < g_name_hi; a += sizeof(buf)) {
        size_t n = (size_t)((g_name_hi - a) < sizeof(buf) ? (g_name_hi - a) : sizeof(buf));
        if (!rr_read(a, buf, n)) { winlen = 0; continue; }
        memcpy(win + winlen, buf, n);
        size_t total = winlen + n;
        uint64_t base = a - (uint64_t)winlen;
        for (size_t i = 0; i + plen <= total && found < max; i++)
            if (memcmp(win + i, pat, plen) == 0)
                out[found++] = base + i + 1;
        size_t k = (total < plen - 1) ? total : plen - 1;
        memmove(win, win + total - k, k);
        winlen = k;
    }
    return found;
}

static uint64_t find_class(const char* name) {
    uint64_t names[8];
    int n = find_names(name, names, 8);
    if (!n) return 0;
    static uint8_t buf[0x10000];
    for (int c = 0; c < n; c++) {
        uint64_t nameptr = names[c];
        for (uint64_t a = g_name_lo; a < g_name_hi; a += sizeof(buf)) {
            size_t sz = (size_t)((g_name_hi - a) < sizeof(buf) ? (g_name_hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != nameptr) continue;
                uint64_t k = a + i - 0x10;
                if (class_plausible(k, name)) return k;
            }
        }
    }
    return 0;
}

/* Character scan. */

/* Resolve only a live, explicitly referenced hiding object in this world.
 * Managed field offsets are generated from the supplied CppSDK; replication of this
 * state for other players still needs live verification. */
static int hidden_object_find(uint64_t character, HIDE_OBJECT* out) {
    uint64_t world = g_world;
    if (!PL(world) || rr_u64(world) != g_k_world) return 0;
    uint64_t state = rr_u64(character + RR_OFF_CHAR_STATE);
    if (!u_is(state, "BattleCharacterStateModel")) return 0;
    uint64_t hidden = rr_u64(state + RR_OFF_STATE_HIDDEN);
    if (!u_is(hidden, "CharacterHideObjectStateModel")) return 0;
    uint64_t data = rr_u64(hidden + RR_OFF_HIDDEN_ID_DATA);
    if (!u_is(data, "BattleEntityIdData") && !u_is(data, "IntData")) return 0;
    int32_t id = -1;
    if (!rr_read(data + RR_OFF_PRIM_VALUE, &id, sizeof(id)) || id < 0) return 0;
    uint64_t dict = rr_u64(world + RR_OFF_WEM_HIDE_OBJECTS), entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) return 0;
    for (int i = 0; i < n; ++i) {
        uint8_t entry[0x18]; int32_t key,hash; uint64_t obj;
        if (!rr_read(entries + (uint64_t)i * 0x18, entry, sizeof(entry))) return 0;
        memcpy(&key, entry + 8, sizeof(key));
        memcpy(&hash,entry,4);if(hash<0)continue;
        memcpy(&obj, entry + 0x10, sizeof(obj));
        if (key != id || !u_is(obj, "HideObjectModel")) continue;
        return rr_hide_object_read(obj,id,out)&&world==g_world&&rr_u64(world)==g_k_world;
    }
    return 0;
}
static int hidden_object_position(uint64_t character,RR_V3* out) {
    HIDE_OBJECT object;if(!hidden_object_find(character,&object))return 0;
    *out=object.pos;return 1;
}

/* Server -> simulated model pairs from BattleEntitiesModel._models. The
 * simulated model is the client-interpolated copy the renderer draws, so its
 * transform and skeleton move smoothly between replication ticks. Identity and
 * the local-player flag stay on the server model. */
typedef struct { uint64_t server, sim; } SIM_PAIR;
static SIM_PAIR g_sim_pair[512];
static int g_nsim_pair;

static void build_sim_map(void) {
    g_nsim_pair = 0;
    if (!PL(g_battle) || !g_k_char) return;
    uint64_t dict = rr_u64(g_battle + RR_OFF_BATTLE_MODELS);
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride)) return;
    if (n <= 0 || n > 4096 || stride < 0x18) return;
    static uint8_t buf[0x10000];
    size_t bytes = (size_t)n * (size_t)stride;
    if (bytes > sizeof(buf)) bytes = sizeof(buf);
    int per = (int)(bytes / (size_t)stride);
    if (per <= 0 || !rr_read(entries, buf, bytes)) return;
    for (int i = 0; i < per && g_nsim_pair < (int)(sizeof(g_sim_pair) / sizeof(g_sim_pair[0])); ++i) {
        uint64_t ent = 0;
        memcpy(&ent, buf + (size_t)i * (size_t)stride + 0x10, 8);
        if (!PL(ent)) continue;
        uint64_t ek = rr_u64(ent);
        if (!ek || !class_named(ek, "BattleCharacterEntityModel")) continue;
        uint64_t server = rr_u64(ent + 0x28);
        uint64_t sim = rr_u64(ent + 0x30);
        if (!PL(server) || !PL(sim) || rr_u64(sim) != g_k_char) continue;
        g_sim_pair[g_nsim_pair].server = server;
        g_sim_pair[g_nsim_pair].sim = sim;
        ++g_nsim_pair;
    }
}

static uint64_t sim_for_server(uint64_t server) {
    if (!PL(server)) return 0;
    for (int i = 0; i < g_nsim_pair; ++i)
        if (g_sim_pair[i].server == server) return g_sim_pair[i].sim;
    return 0;
}

/* The replicated phase is a reference to one of the static enum items.
 * KnockoutPhaseDescription derives from EnumItem -> Identified, so each item
 * carries an Id string at +0x10 (when populated) and the enum Index at +0x18.
 * The phase is authoritative when it resolves:
 *   Id/Index match <KnockedOut>   -> down
 *   any other resolved phase      -> not down (DelayAfterRevive is the short
 *                                    post-revive window and must not filter)
 *   phase missing/unresolvable    -> fall back to the end timestamps below
 *
 * KnockoutEndTs and ReviveEndTs are the down timers. KnockdownEndTs is the
 * short ragdoll produced by a car hit: the player stays a valid aim target, so
 * it is recorded for diagnostics and never contributes to "down". Timestamps
 * are trusted only when they are plausible Unix milliseconds close to the
 * local clock; another base leaves the body unknown instead of guessing. A
 * filter only acts on positive evidence, so unknown is never knocked.
 *
 * The phase class has three static reference fields, laid out in metadata
 * order:
 *   +0x00  <Enum>k__BackingField        (Framework.Replication.Enum.Enum<T>)
 *   +0x08  <KnockedOut>k__BackingField  (KnockoutPhaseDescription)
 *   +0x10  <DelayAfterRevive>k__BackingField
 * The replicated field can hand back an equivalent instance rather than the
 * exact static pointer, so the index comparison uses the KnockedOut item's
 * Index instead of pointer identity. */
static uint64_t g_knocked_phase_statics;
static int32_t  g_knocked_out_index = -1;
static int      g_knockout_logged;
static int      g_knockout_chain_logged;
static unsigned g_knockout_seen;
static DWORD    g_knockout_scan_at;

static int contains_nocase(const char* hay, const char* needle) {
    if (!hay || !needle || !needle[0]) return 0;
    const size_t n = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < n && p[i]) {
            char a = p[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
            ++i;
        }
        if (i == n) return 1;
    }
    return 0;
}

static int64_t unix_now_ms(void) {
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (int64_t)((u.QuadPart - 116444736000000000ULL) / 10000ULL);
}

/* Same read, but distinguishes an unreadable value from a stored zero. A
 * knockout timer of zero and a missing timer mean different things. */
static int prim_long_read(uint64_t owner, unsigned off, int64_t* out) {
    uint64_t ref = rr_u64(owner + off);
    int64_t v = 0;
    if (!PL(ref) || !rr_read(ref + RR_OFF_PRIM_VALUE, &v, sizeof v)) return 0;
    if (out) *out = v;
    return 1;
}

static int ts_active(int64_t ts, int64_t now) {
    const int64_t limit = 15 * 60 * 1000; /* a wild clock skew is not evidence */
    return ts > 1000000000000LL && ts > now && ts - now <= limit;
}

static int enum_item_index(uint64_t item, int32_t* out) {
    int32_t v = -1;
    if (!PL(item) || !out) return 0;
    if (!rr_read(item + RR_OFF_ENUM_INDEX, &v, sizeof v)) return 0;
    if (v < 0 || v > 255) return 0;
    *out = v;
    return 1;
}

static int32_t knockout_out_index(uint64_t item) {
    uint64_t knocked, cls;
    int32_t idx = -1;

    if (g_knocked_out_index >= 0) return g_knocked_out_index;
    if (!PL(g_knocked_phase_statics)) {
        cls = u_klass(item);
        if (!(PL(cls) && u_is(item, "KnockoutPhaseDescription"))) {
            /* The value object's class name is the cheap authoritative check.
             * Only fall back to the image class tables when it does not match
             * (the phase instances are shared statics, so their Il2CppClass*
             * is not always exposed through the object header during a
             * re-registration). Throttle the sweep so a miss cannot hitch
             * the Present thread every frame. */
            DWORD now = GetTickCount();
            cls = 0;
            if (g_knockout_scan_at == 0 ||
                now - g_knockout_scan_at >= 2000) {
                g_knockout_scan_at = now;
                cls = il2cpp_api_class_scan("KnockoutPhaseDescription");
            }
            if (!PL(cls)) return -1;
        }
        g_knocked_phase_statics = u_static_fields(cls);
    }
    if (!PL(g_knocked_phase_statics)) return -1;

    knocked = rr_u64(g_knocked_phase_statics + RR_OFF_KNOCKED_OUT_STATIC);
    if (!enum_item_index(knocked, &idx)) {
        if (!g_knockout_logged) {
            g_knockout_logged = 1;
            dlog("knockout: statics=0x%llX slot +0x%X unresolved item=0x%llX",
                 (unsigned long long)g_knocked_phase_statics,
                 RR_OFF_KNOCKED_OUT_STATIC, (unsigned long long)knocked);
        }
        return -1;
    }
    g_knocked_out_index = idx;
    if (!g_knockout_logged) {
        g_knockout_logged = 1;
        dlog("knockout: statics=0x%llX knocked=0x%llX index=%d",
             (unsigned long long)g_knocked_phase_statics,
             (unsigned long long)knocked, idx);
    }
    return idx;
}

/* Match only down phases. "knockdown" is deliberately absent: it names the
 * car-hit ragdoll and must stay targetable. */
static int knockout_down_id(const char* id) {
    return id && (contains_nocase(id, "knockedout") ||
                  contains_nocase(id, "knocked_out") ||
                  contains_nocase(id, "knocked out") ||
                  contains_nocase(id, "knockout") ||
                  contains_nocase(id, "knock_out") ||
                  contains_nocase(id, "downed"));
}

/* -1 unknown, 0 not down, 1 down. This reads the *label* only: the replicated
 * phase description records what the last knockout event was. The server can
 * leave that label on a body after a revive, so it must never decide the state
 * on its own - knockout_common_state() below treats the end timestamps as the
 * live window and only falls back to this label when the timers are missing. */
static int knockout_primitive_state(uint64_t prim, unsigned* src) {
    uint64_t item, idstr;
    char pid[64] = {0};
    int32_t actual = -1;
    int32_t knocked;
    int have_index, have_id;

    if (!PL(prim)) return -1;
    item = rr_u64(prim + RR_OFF_PRIM_VALUE);
    if (!PL(item)) return -1;
    have_index = enum_item_index(item, &actual);
    idstr = rr_u64(item + RR_OFF_IDENTIFIED_ID);
    have_id = PL(idstr) && u_string(idstr, pid, sizeof pid) > 0;

    /* Log each distinct phase index/id once. This proves what the replicated
     * field carries without flooding the discovery log. */
    if (have_index && actual < 32 && !(g_knockout_seen & (1u << actual))) {
        char cn[96] = {0};
        g_knockout_seen |= 1u << actual;
        u_class_name(u_klass(item), cn, sizeof(cn));
        dlog("knockout: phase index=%d item=0x%llX id='%s' class='%s'",
             actual, (unsigned long long)item, have_id ? pid : "?", cn);
    }

    if (have_id && knockout_down_id(pid)) {
        if (src) *src |= RR_DOWN_SRC_PHASE_ID;
        return 1;
    }
    if (have_index) {
        knocked = knockout_out_index(item);
        if (knocked >= 0) {
            if (actual == knocked) {
                if (src) *src |= RR_DOWN_SRC_PHASE_INDEX;
                return 1;
            }
            return 0;
        }
    }
    if (have_id) return 0;   /* a named phase that is not a down phase */
    return -1;
}

/* -1 unreadable, 0 not a knockout animation, 1 a knockout animation.
 *
 * AnimatorState is the animation the replicated character is actually playing,
 * and it is the only source that is current in both directions: a knocked body
 * plays KnockoutOut / KnockoutIn* / KnockdownInKnockout, while a revived body
 * is back in Idle/Movement even though KnockoutPhase still carries the last
 * knockout label (the enum has no "standing" item, so the label is simply not
 * cleared). Car-hit ragdolls play KnockdownForward/Backward and must stay
 * targetable; those ids contain no "knockout" substring. */
static int knockout_animator_state(uint64_t common, unsigned* src) {
    uint64_t prim = rr_u64(common + RR_OFF_COMMON_ANIMATOR_STATE);
    uint64_t item, idstr;
    char id[96] = {0};
    int down;

    if (!PL(prim)) return -1;
    item = rr_u64(prim + RR_OFF_PRIM_VALUE);
    if (!PL(item)) return -1;
    idstr = rr_u64(item + RR_OFF_IDENTIFIED_ID);
    if (!PL(idstr) || u_string(idstr, id, sizeof id) <= 0 || !id[0]) return -1;
    /* A numeric identifier ("17") cannot prove which animation is playing;
     * only a named state can be compared against the knockout names. */
    {
        int named = 0;
        for (const char* q = id; *q; ++q) {
            char c = *q;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) { named = 1; break; }
        }
        if (!named) return -1;
    }

    down = knockout_down_id(id);
    /* Log every distinct animator id once: this proves which string the game
     * replicates for a downed body and which one it shows after the revive. */
    {
        static char seen[16][48];
        static int nseen;
        int known = 0;
        for (int i = 0; i < nseen; ++i)
            if (!strcmp(seen[i], id)) { known = 1; break; }
        if (!known && nseen < 16) {
            int32_t index = -1;
            int have_index = enum_item_index(item, &index);
            snprintf(seen[nseen], sizeof(seen[0]), "%s", id);
            ++nseen;
            dlog("knockout: animator id='%s' index=%d%s", id, have_index ? index : -1,
                 down ? " (down)" : "");
        }
    }
    if (down) {
        if (src) *src |= RR_DOWN_SRC_ANIM;
        return 1;
    }
    return 0;
}

/* One body's down state. Four replicated sources carry it:
 *   KnockoutEndTs / ReviveEndTs / KnockdownEndTs - the running windows
 *   AnimatorState  - the animation currently playing (KnockoutOut, Idle, ...)
 *   KnockoutPhase  - the label of the last knockout event (knocked_out,
 *                    delay_after_revive, ...)
 *   KnockoutModel._endTs - the same window on the model copy
 * The timers lead. A replicated end timestamp in the future is the only source
 * that is current in both directions: the server sets it when the body goes
 * down and clears it when the revive completes. Field evidence: knocked bodies
 * carry a live KnockoutEndTs or KnockdownEndTs (~now + a few seconds) while a
 * revived body has all three slots cleared to 0, so "any live window" is the
 * down state and "all windows cleared" is up.
 *
 * The animator state is a positive source only. A downed remote often reports
 * a standing animation id (idle / movement) while it lies on the ground, so an
 * idle animator must never clear a live timer. It is still trusted when it
 * names a knockout animation and no timer replicated yet.
 *
 * The phase label alone is the last resort. It is not cleared on revive (the
 * enum has no "standing" item) and used to keep every revived player filtered
 * by "ignore downed players", so it only decides when no timer slot is
 * readable at all. */
static int knockout_common_state(uint64_t common, unsigned* src,
                                 int64_t* ko_out, int64_t* rv_out, int64_t* kd_out) {
    uint64_t prim;
    unsigned psrc = 0, asrc = 0;
    int phase, anim, state;
    int64_t ko = 0, rv = 0, kd = 0;
    int have_ko = 0, have_rv = 0, have_kd = 0;
    const int64_t now = unix_now_ms();

    if (src) *src = 0;
    if (ko_out) *ko_out = 0;
    if (rv_out) *rv_out = 0;
    if (kd_out) *kd_out = 0;
    if (!PL(common)) return -1;

    prim = rr_u64(common + RR_OFF_COMMON_KNOCKOUT_PHASE);
    if (!g_knockout_chain_logged) {
        uint64_t item = PL(prim) ? rr_u64(prim + RR_OFF_PRIM_VALUE) : 0;
        g_knockout_chain_logged = 1;
        dlog("knockout: common=0x%llX phase=0x%llX item=0x%llX",
             (unsigned long long)common, (unsigned long long)prim,
             (unsigned long long)item);
    }
    phase = knockout_primitive_state(prim, &psrc);
    anim = knockout_animator_state(common, &asrc);

    have_ko = prim_long_read(common, RR_OFF_COMMON_KNOCKOUT_END_TS, &ko);
    have_rv = prim_long_read(common, RR_OFF_COMMON_REVIVE_END_TS, &rv);
    have_kd = prim_long_read(common, RR_OFF_COMMON_KNOCKDOWN_END_TS, &kd);

    if (have_ko && ts_active(ko, now)) {
        state = 1;
        if (src) *src |= RR_DOWN_SRC_KO_TS;
    } else if (have_rv && ts_active(rv, now)) {
        state = 1;
        if (src) *src |= RR_DOWN_SRC_REVIVE_TS;
    } else if (have_kd && ts_active(kd, now)) {
        state = 1;
        if (src) *src |= RR_DOWN_SRC_KNOCKDOWN_TS;
    } else if (anim == 1) {
        /* A knockout animation with no live window: the timer primitive has
         * not replicated yet, the animation has. */
        state = 1;
        if (src) *src |= asrc;
    } else if (anim == 0 || have_ko || have_rv || have_kd) {
        /* An idle/movement animator, or every readable window already cleared:
         * the revive completed and the phase label is stale. */
        state = 0;
    } else {
        state = phase;
        if (state > 0 && src) *src |= psrc;
    }

    if (ko_out) *ko_out = ko;
    if (rv_out) *rv_out = rv;
    if (kd_out) *kd_out = kd;
    return state;
}

/* Fallback for a character whose common data has not replicated yet. The
 * model carries its own end timestamp, so the same rule applies: the timer
 * decides and the phase label is only used when the timer slot is missing. */
static int knockout_model_state(uint64_t character, unsigned* src) {
    uint64_t km = rr_u64(character + RR_OFF_CHAR_KNOCKOUT);
    int64_t end = 0;
    unsigned msrc = 0;
    int phase;
    if (!PL(km) || !u_is(km, "KnockoutModel")) return -1;
    if (prim_long_read(km, RR_OFF_KNOCKOUT_END_TS, &end)) {
        if (ts_active(end, unix_now_ms())) {
            if (src) *src |= RR_DOWN_SRC_MODEL;
            return 1;
        }
        return 0;
    }
    phase = knockout_primitive_state(rr_u64(km + RR_OFF_KNOCKOUT_PHASE), &msrc);
    if (phase > 0 && src) *src |= RR_DOWN_SRC_MODEL | msrc;
    return phase;
}

/* Full classification for one body. The model primitive covers a freshly
 * spawned character whose common copy has not arrived yet. */
static int knockout_classify(uint64_t character, uint64_t common, unsigned* src,
                             int64_t* ko, int64_t* rv, int64_t* kd) {
    int state = knockout_common_state(common, src, ko, rv, kd);
    if (state < 0) {
        int ms = knockout_model_state(character, src);
        if (ms >= 0) state = ms;
    }
    return state;
}

static void fill_entry(ENT_CACHE* c, uint64_t p) {
    memset(c, 0, sizeof(*c));
    c->obj = p;
    c->armor = -1;
    c->crouch = -1;
    c->knocked_state = -1;
    c->vehicle_id = -1;
    c->local = PL(rr_u64(p + RR_OFF_CHAR_PBM));

    uint8_t head[0x60];
    if (!rr_read(p, head, sizeof(head))) { c->obj = 0; return; }
    /* Recheck the class pointer before using a cached object. Freed objects
     * can retain readable bytes until the allocator reuses their storage.
     */
    {
        uint64_t klass = 0;
        memcpy(&klass, head, 8);
        if (klass != g_k_char) { c->obj = 0; return; }
    }
    memcpy(&c->id, head + RR_OFF_CHAR_ID, 4);
    memcpy(&c->tr, head + RR_OFF_CHAR_TRANSFORM, 8);
    c->tr_server = c->tr;
    /* SkeletonModel is at +0x138, outside the 0x60-byte header read. */
    c->skel = rr_u64(p + RR_OFF_CHAR_SKELETON);
    /* Prefer the interpolated model for transform and skeleton: its position is
     * what the renderer shows, and it updates smoothly instead of stepping at
     * the replication rate (which also jitters while riding in vehicles). */
    {
        uint64_t sim = sim_for_server(p);
        if (PL(sim)) {
            int32_t sim_id = -1;
            uint64_t tr = rr_u64(sim + RR_OFF_CHAR_TRANSFORM);
            uint64_t sk = rr_u64(sim + RR_OFF_CHAR_SKELETON);
            rr_read(sim + RR_OFF_CHAR_ID, &sim_id, sizeof(sim_id));
            /* A recycled pair must not lend another character's rig or
             * transform; the id is the only identity the sim copy carries. */
            if (sim_id == c->id) {
                if (PL(tr)) { c->tr = tr; c->tr_sim = tr; }
                if (PL(sk)) c->skel = sk;
            }
        }
    }
    if (!c->local || br_get()->show_self) {
        HIDE_OBJECT hidden;
        if(hidden_object_find(p,&hidden)) {
            c->hidden_in_object=1;c->hidden_pos=hidden.pos;c->hidden_anchor=hidden.anchor;
        }
    }
    if (!PL(c->tr) && !c->hidden_in_object) { c->obj = 0; return; }

    uint64_t data = rr_u64(p + RR_OFF_CHAR_DATA);
    if (PL(data)) {
        uint64_t common = rr_u64(data + RR_OFF_DATA_COMMON);
        uint64_t pub = rr_u64(data + RR_OFF_DATA_PUBLIC);
        /* Category detection uses the role name; retain the weapon chain below. */
        if (PL(common)) {
            uint64_t ref = rr_u64(common + RR_OFF_COMMON_ROLE);
            uint64_t desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
            uint64_t str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
            if (PL(str)) u_string(str, c->role, sizeof(c->role));
            c->role[sizeof(c->role) - 1] = 0;
            /* Require a replicated role to reject templates and unspawned objects
             * that would otherwise appear as stationary markers.
             */
            if (!c->role[0]) { c->obj = 0; return; }
            {
                unsigned ksrc = 0;
                int64_t ko = 0, rv = 0, kd = 0;
                int kstate = knockout_classify(p, common, &ksrc, &ko, &rv, &kd);
                c->knocked = kstate > 0;
                c->knocked_state = kstate;
                c->knocked_src = ksrc;
                c->ko_end = ko;
                c->rv_end = rv;
                c->kd_end = kd;
            }
            /* The item in hands is replicated for remote characters. */
            ref = rr_u64(common + RR_OFF_COMMON_ITEM_IN_HANDS);
            desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
            str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
            if (PL(str)) u_string(str, c->weapon, sizeof(c->weapon));
        }
        if (PL(pub)) {
            uint64_t bd = rr_u64(pub + RR_OFF_PUBLIC_ARMOR);
            if (PL(bd)) { uint8_t b = 0; if (rr_read(bd + RR_OFF_PRIM_VALUE, &b, 1)) c->armor = b; }
        }
    }
    uint64_t wm = rr_u64(p + RR_OFF_CHAR_WEAPON);
    if (!c->weapon[0] && PL(wm)) {
        uint64_t eq = rr_u64(wm + RR_OFF_WEAPON_ITEM);
        uint64_t ref = PL(eq) ? rr_u64(eq + RR_OFF_WEAPON_ITEM) : 0;
        uint64_t desc = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
        uint64_t str = PL(desc) ? rr_u64(desc + RR_OFF_DESC_NAME) : 0;
        if (PL(str)) u_string(str, c->weapon, sizeof(c->weapon));
        c->weapon[sizeof(c->weapon) - 1] = 0;
    }
    /* seated in a vehicle: InVehicleModel._entityId is -1 when on foot */
    uint64_t iv = rr_u64(p + RR_OFF_CHAR_INVEH);
    if (PL(iv)) {
        uint64_t eid = rr_u64(iv + RR_OFF_INVEH_ID);
        int v = -1;
        if (PL(eid) && !rr_read(eid + 0x18, &v, sizeof(v))) v = -1;
        c->inveh = (v >= 0) ? 1 : 0;
        c->vehicle_id = v;
        if (c->inveh) {
            uint64_t vt = rr_u64(iv + RR_OFF_INVEH_TYPE);
            uint64_t d = PL(vt) ? rr_u64(vt + 0x18) : 0;
            uint64_t s = PL(d) ? rr_u64(d + 0x10) : 0;
            if (PL(s)) u_string(s, c->veh, sizeof(c->veh));
        }
    }
    uint64_t cr = rr_u64(p + RR_OFF_CHAR_CROUCH);
    if (PL(cr)) {
        uint64_t bd = rr_u64(cr + RR_OFF_CROUCH_BOOL);
        if (PL(bd)) { uint8_t b = 0; if (rr_read(bd + RR_OFF_PRIM_VALUE, &b, 1)) c->crouch = b; }
    }
}

typedef struct { uint64_t lo, hi; volatile LONG count; } SCAN_CTX;
static volatile LONG g_scan_idx;   /* shared across regions in one pass */

#define RR_MAX_REGIONS 32768
#define RR_MAX_HEAP 512
typedef struct { uint64_t base, size; } RR_HEAP;
typedef struct { uint64_t world, battle; int nregions; RR_HEAP regions[RR_MAX_REGIONS]; } BATTLE_SCAN;
static volatile LONG g_battle_scan_busy = 0;
void game_scene_debug(uint64_t* battle, uint64_t* updater, int* scanning) {
    if (battle) *battle=g_battle;
    if (updater) *updater=g_views_updater;
    if (scanning) *scanning=(int)InterlockedCompareExchange(&g_battle_scan_busy,0,0);
}
static char g_dbg[160] = "?";
static RR_HEAP g_regions[RR_MAX_REGIONS];
static int     g_nregions;
static RR_HEAP g_heap[RR_MAX_HEAP];
static int     g_nheap;
static RR_HEAP g_inst_regions[16];   /* regions that produced instances */

/* Size-ordered region list: instance heaps are the largest regions, so a
 * single-instance search finds its target sooner than an address-order sweep. */
static int g_scan_order[RR_MAX_REGIONS];
static int g_scan_order_n = 0;
static int g_scan_order_src = -1;

static void build_region_order(void) {
    if (g_scan_order_src == g_nregions && g_scan_order_n == g_nregions) return;
    g_scan_order_src = g_nregions;
    g_scan_order_n = g_nregions;
    for (int i = 0; i < g_nregions; ++i) g_scan_order[i] = i;
    for (int i = 1; i < g_nregions; ++i) {
        int idx = g_scan_order[i];
        uint64_t size = g_regions[idx].size;
        int j = i - 1;
        while (j >= 0 && g_regions[g_scan_order[j]].size < size) {
            g_scan_order[j + 1] = g_scan_order[j];
            --j;
        }
        g_scan_order[j + 1] = idx;
    }
}

/* Resolve a class by name and validate it from its field table. Retries the
 * time-boxed string scan so a cold start can cover the process over several
 * slices instead of a single 2 s pass. */
static uint64_t resolve_named_class(const char* name, const char* field) {
    collect_hits_reset();
    for (int attempt = 0; attempt < 8; ++attempt) {
        collect_hits(name);
        dlog("resolve_named %s attempt=%d hits=%ld", name, attempt,
             (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS));
        if (!g_nhits) continue;
        collect_candidates(name);
        for (int i = 0; i < g_ncands; ++i) {
            if (class_named(g_cands[i], name) && class_has_field(g_cands[i], field))
                return g_cands[i];
        }
        /* The hit(s) did not yield a matching class; drop the hint so the next
         * attempt continues the sweep instead of rescanning the same window. */
        collect_hits_clear_hint();
    }
    return 0;
}

/* Find an instance of a class whose field at want_off points at a managed object
 * of class want_field_class. Stops at the first validated candidate. */
static uint64_t find_instance_of(uint64_t klass, unsigned want_off,
                                 const char* want_field_class) {
    if (!PL(klass)) return 0;
    build_region_order();
    static uint8_t buf[0x10000];
    for (int oi = 0; oi < g_scan_order_n; ++oi) {
        const RR_HEAP* r = &g_regions[g_scan_order[oi]];
        if (r->size < 0x1000) continue;
        for (uint64_t off = 0; off + 8 <= r->size; off += sizeof(buf)) {
            size_t n = (size_t)((r->size - off) < sizeof(buf) ? (r->size - off) : sizeof(buf));
            if (!rr_read(r->base + off, buf, n)) continue;
            for (size_t i = 0; i + 8 <= n; i += 8) {
                uint64_t v = 0;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                uint64_t obj = r->base + off + i;
                uint64_t ref = rr_u64(obj + want_off);
                if (!PL(ref)) continue;
                uint64_t ref_cls = rr_u64(ref);
                if (PL(ref_cls) && class_named(ref_cls, want_field_class)) return obj;
            }
        }
    }
    return 0;
}

/* Resolve the UnityEntry component through the native GameObjectManager list.
 *
 * Layout on the current build (from the community chain and validated against
 * the live GOM):
 *   gom  = [UnityPlayer + 0x2230768]
 *   head = [gom + 0x18], end = [gom + 0x10]
 *   node: next [node+0x8], GameObject [node+0x10]
 *   GameObject: native name char* [go+0x50], component array [go+0x20],
 *               component count [go+0x30], slots 0x10 bytes with the native
 *               component at +8
 *   managed: GC handle at [native+0x18] & ~7 dereferenced, or [native+0x28]
 *
 * This avoids the multi-second metadata string scan. Returns 0 when the list
 * or the component cannot be resolved; the caller then falls back to the
 * class-name scan. */
static uint64_t gom_entry(void) {
    uint64_t up = 0; uint32_t us = 0;
    if (!rr_module("UnityPlayer.dll", &up, &us)) return 0;
    uint64_t gom = rr_u64(up + 0x2230768ULL);
    if (!PL(gom)) return 0;
    uint64_t node = rr_u64(gom + 0x18);
    uint64_t end  = rr_u64(gom + 0x10);
    if (!PL(node)) return 0;
    for (int n = 0; n < 4096; ++n) {
        if (!PL(node) || node == end) break;
        uint64_t go = rr_u64(node + 0x10);
        if (PL(go)) {
            char name[64] = {0};
            if (ascii_at(rr_u64(go + 0x50), name, sizeof(name)) && !strcmp(name, "UnityEntry")) {
                uint64_t comps = rr_u64(go + 0x20);
                int count = rr_i32(go + 0x30);
                if (PL(comps) && count > 0 && count <= 256) {
                    for (int c = 0; c < count; ++c) {
                        uint64_t native = rr_u64(comps + (uint64_t)c * 0x10 + 8);
                        if (!PL(native)) continue;
                        uint64_t handle = rr_u64(native + 0x18) & ~(uint64_t)7;
                        uint64_t managed = PL(handle) ? rr_u64(handle) : 0;
                        if (PL(managed) && class_named(rr_u64(managed), "UnityEntry")) return managed;
                        managed = rr_u64(native + 0x28);
                        if (PL(managed) && class_named(rr_u64(managed), "UnityEntry")) return managed;
                    }
                }
                return 0;
            }
        }
        uint64_t next = rr_u64(node + 8);
        if (!PL(next) || next == node) break;
        node = next;
    }
    return 0;
}

/* Resolve the UnityEntry singleton and walk its chain to the world. The entry
 * class is found by name (metadata string scan) and its instance by one
 * size-ordered scan; after that the chain is a handful of reads. */
static uint64_t g_entry_inst = 0;

static int entry_roots_class(ENTRY_ROOTS* roots) {
    uint64_t inst = 0;
    /* Cached entry first: the worker re-runs this every few seconds and the GOM
     * walk is only needed once per process. */
    if (PL(g_entry_inst) && PL(g_k_entry) && rr_u64(g_entry_inst) == g_k_entry)
        inst = g_entry_inst;
    if (!PL(inst)) {
        inst = gom_entry();
        if (PL(inst)) {
            g_k_entry = rr_u64(inst);
            g_entry_inst = inst;
            dlog("entry_gom=0x%llX class=0x%llX",
                 (unsigned long long)inst, (unsigned long long)g_k_entry);
        }
    }
    if (!PL(inst)) {
        if (!PL(g_k_entry)) g_k_entry = resolve_named_class("UnityEntry", "_game");
        dlog("entry_class=0x%llX", (unsigned long long)g_k_entry);
        if (!PL(g_k_entry)) return 0;
        inst = find_instance_of(g_k_entry, 0x28, "Game");
        g_entry_inst = inst;
        dlog("entry_inst=0x%llX", (unsigned long long)inst);
    }
    if (!PL(inst)) return 0;
    uint64_t game = rr_u64(inst + 0x28);
    if (!PL(game) || !class_named(rr_u64(game), "Game")) return 0;
    uint64_t model = 0;
    for (int i = 0; i < 2 && !PL(model); ++i) {
        unsigned off = i ? 0xD8u : 0xD0u;
        uint64_t cand = rr_u64(game + off);
        if (PL(cand) && class_named(rr_u64(cand), "GameModel")) model = cand;
    }
    if (!PL(model)) return 0;
    uint64_t bm = rr_u64(model + 0x10);
    if (!PL(bm) || !class_named(rr_u64(bm), "BattleModel")) return 0;
    uint64_t be = rr_u64(bm + 0x90);
    if (!PL(be) || !class_named(rr_u64(be), "BattleEntitiesModel")) return 0;
    uint64_t world = rr_u64(be + 0x60);
    if (!PL(world) || !class_named(rr_u64(world), "WorldEntitiesModel")) {
        world = rr_u64(bm + RR_OFF_BATTLE_WORLD_B);
        if (!PL(world) || !class_named(rr_u64(world), "WorldEntitiesModel")) return 0;
    }
    roots->world = world;
    roots->battle = be;
    roots->battle_model = bm;
    uint64_t camera = rr_u64(bm + RR_OFF_BATTLE_CAMERA);
    if (camera_validate(camera)) roots->camera = camera;
    dlog("entry_roots_class world=0x%llX battle=0x%llX bm=0x%llX camera=0x%llX",
         (unsigned long long)world, (unsigned long long)be,
         (unsigned long long)bm, (unsigned long long)roots->camera);
    return 1;
}
static int     g_ninst_regions;
/* The heap fallback is bounded so a scan can never hold the worker (and the
 * world re-check at the top of its loop) for minutes. Regions are visited from
 * a rotating cursor, so consecutive passes eventually cover all of them. */
#define SCAN_BUDGET_MS 3000
static volatile LONG g_scan_deadline;   /* GetTickCount deadline, 0 = none */
static volatile LONG g_region_cursor;

static DWORD WINAPI char_scan_thread(LPVOID param) {
    SCAN_CTX* s = (SCAN_CTX*)param;
    uint8_t buf[0x10000];
    for (uint64_t a = s->lo; a < s->hi; a += sizeof(buf)) {
        LONG deadline = InterlockedCompareExchange(&g_scan_deadline, 0, 0);
        if (deadline && (DWORD)GetTickCount() >= (DWORD)deadline) return 0;
        size_t n = (size_t)((s->hi - a) < sizeof(buf) ? (s->hi - a) : sizeof(buf));
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v != g_k_char) continue;
            uint64_t p = a + i;
            if (!PL(rr_u64(p))) continue;
            LONG idx = InterlockedIncrement(&g_scan_idx) - 1;   /* shared across regions */
            if (idx < RR_MAX_PLAYERS) fill_entry(&g_stage[idx], p);
        }
    }
    return 0;
}

/* ---- threading ----------------------------------------------------------- */

/* The in-process payload lives inside an anti-cheat protected game, where a
 * thread created by the image kills the process before that thread executes its
 * first instruction; the same image running everything on the game's own
 * threads survives. Every worker below therefore has a sequential path, chosen
 * by this switch, and the payload pumps the discovery engine from the render
 * hook instead of sleeping in a loop of its own. Standalone tools leave it 0. */
static int g_no_threads;

void rr_set_no_threads(int on) { g_no_threads = on ? 1 : 0; }

/* One worker on a pool thread, or inline when threads are disabled. Returns a
 * handle to wait on, or NULL when arg has already been consumed. */
static HANDLE rr_spawn(LPTHREAD_START_ROUTINE fn, void* arg) {
    HANDLE h;
    if (g_no_threads) { fn(arg); return NULL; }
    h = CreateThread(NULL, 0, fn, arg, 0, NULL);
    if (!h) fn(arg);
    return h;
}

/* Discovery runs from the Present hook in this host, so a heap walk there
 * freezes the picture: rr_int.log holds passes of two to eleven seconds at
 * every scene change, and Windows logged the game as an unresponsive window.
 * Every unbounded search reachable from the pump is time-sliced instead, and
 * the slice is advanced from game_pump() one frame at a time. */
#define RR_PUMP_SLICE_MS 2
static const char*   g_pump_step = "idle";
static void scene_job_step(DWORD deadline);
static void scene_job_abort(DWORD retry_ms);

static int scan_window(uint64_t lo, uint64_t hi) {
    if (lo >= hi) return 0;
    LONG before = g_scan_idx;          /* the shared counter is the tally */
    SCAN_CTX s[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    uint64_t span = (hi - lo) / SCAN_THREADS;
    if (span < 0x10000) span = 0x10000;
    for (int i = 0; i < SCAN_THREADS; i++) {
        s[i].lo = lo + span * (uint64_t)i;
        s[i].hi = (i == SCAN_THREADS - 1) ? hi : lo + span * (uint64_t)(i + 1);
        s[i].count = 0;
        th[i] = rr_spawn(char_scan_thread, &s[i]);
    }
    if (!g_no_threads) {
        WaitForMultipleObjects(SCAN_THREADS, th, TRUE, INFINITE);
        for (int i = 0; i < SCAN_THREADS; i++) CloseHandle(th[i]);
    }
    return (int)(g_scan_idx - before);
}

static int cache_from_world(void);
static int cache_from_entities(void);
static uint64_t find_world_instance(void);
static DWORD WINAPI battle_scan_worker(LPVOID p);
static void cache_vehicles(void);
static void cache_loot(int kind);
static int views_updater_valid(uint64_t updater, uint64_t battle);

static int instance_scan(uint64_t lo, uint64_t hi) {
    if (!g_k_char) return 0;
    if (PL(g_world)) {
        /* Refresh the server -> simulated pairs before rebuilding the roster,
         * so entries pick up the interpolated transform and skeleton. */
        build_sim_map();
        /* The world dictionary is authoritative for identity and for the local
         * player. The entity-map roster (SimulatedModel) is only a fallback:
         * taking it first can lose the local player, which invalidates the
         * camera and hides every world-space ESP layer while the FOV circle
         * keeps drawing. */
        int wc = cache_from_world();
        if (wc < 0) wc = cache_from_entities();
        if (wc >= 0) return wc;
        if (wc == -2) {
            /* An incomplete read is not proof that the world was destroyed. */
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            int count = g_ncache;
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
            return count;
        }
        /* A recycled world pointer must never turn into a heap-wide roster. */
        g_world = 0;
        if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
        g_ncache = 0;
        g_nvehicles = 0;
        if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        return 0;
    }
    if (g_k_world) return 0; /* wait for the current world's roster */
    /* The frame thread never sweeps the heap: a full-roster fallback there is
     * seconds of frozen picture. The world is resolved by entry_roots (Game
     * object manager) and the dictionary path above; this sweep remains for
     * the standalone threaded host, where it runs off the render thread. */
    if (g_no_threads) return 0;
    /* Authoritative path: the game's own roster dictionary. Object scanning is
     * only the fallback - it also finds pre-allocated, not-spawned characters,
     * which show up as markers on people who are not in the world. */
    int total = 0;
    if (g_nregions > 0) {
        int start = (int)((DWORD)InterlockedCompareExchange(&g_region_cursor, 0, 0) % (DWORD)g_nregions);
        DWORD deadline = GetTickCount() + SCAN_BUDGET_MS;
        InterlockedExchange(&g_scan_deadline, (LONG)deadline);
        for (int k = 0; k < g_nregions; k++) {
            int i = (start + k) % g_nregions;
            total += scan_window(g_regions[i].base, g_regions[i].base + g_regions[i].size);
            if ((DWORD)GetTickCount() >= deadline) {
                InterlockedExchange(&g_region_cursor, (LONG)((i + 1) % g_nregions));
                break;
            }
        }
        InterlockedExchange(&g_scan_deadline, 0);
    } else {
        total = scan_window(lo, hi);
    }

    int limit = (total < RR_MAX_PLAYERS) ? total : RR_MAX_PLAYERS;
    int n = 0;
    for (int i = 0; i < limit; i++) {
        if (!g_stage[i].obj) continue;
        if (n != i) g_stage[n] = g_stage[i];
        n++;
    }
    g_stage_n = n;

    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)n);
    g_ncache = n;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);

    if (n) g_anchor = g_cache[0].obj;
    return n;
}

static uint64_t find_camera_scan(void);

/* Refresh the roster on a worker thread so long scans do not block
 * position sampling.
 */
/* One discovery pass. The timers that lived on the old loop's stack are statics
 * now, so the pass can be pumped from any thread the host already owns; the wake
 * guard reproduces the old Sleep cadence. */
static void scan_pass(void) {
    static DWORD last_full, last_camera_scan, last_battle_scan, last_world_scan,
                 last_loot_scan, last_markers_scan, last_loot_entities_scan,
                 last_hide_scan, last_entry_scan, last_entry_success;
    static DWORD last_heap_world, heap_world_wait = 20000;
    static DWORD last_wake;
    static int entry_seen;
    DWORD now;
    int full;

    if (!last_full) {
        DWORD t = GetTickCount();
        last_full = t;
        last_camera_scan = t - 5000;
        last_battle_scan = t - 30000;
        last_world_scan = t - 8000;
        last_loot_scan = t - 2000;
        last_markers_scan = t - 2000;
        last_loot_entities_scan = t - 2000;
        last_hide_scan = t - 10000;
        last_entry_scan = t - 8000;
    }
    /* The live world dictionary is cheap to read. Refresh it promptly so
     * characters entering replication range don't wait four seconds to
     * appear; keep the slower interval for the heap-scan fallback. The
     * in-process host also wakes often while the world is missing: that is
     * the window where entry_roots re-detects a scene, and a four-second
     * wait there is what the player sees as a late ESP. */
    now = GetTickCount();
    {
        DWORD wake = (PL(g_world) && g_ncache > 0) ? 500u
                   : (g_no_threads ? 250u : 4000u);
        if (now - last_wake < wake) return;
    }
    last_wake = now;
    for (;;) {
        /* Without a world anchor the fallback scan cannot produce a roster, so
         * run it periodically instead of on every pass: the entry_roots check
         * above must stay the fast path that notices a loading match. */
        /* The heap sweep only earns its cost once a scene exists; on a host that
         * cannot own a thread the menu has to stay cheap. */
        full = (PL(g_world) || g_ncache > 0) &&
               ((now - last_full >= (g_no_threads ? 300000u : 40000u)) || g_ncache == 0);

        if (now - last_entry_scan >= (g_no_threads && !PL(g_world) ? 500u : 8000u)) {
            ENTRY_ROOTS roots;
            DWORD t_entry = GetTickCount();
            int roots_ok;
            last_entry_scan = now;
            g_pump_step = "entry";
            roots_ok = entry_roots(&roots);
            dlog("pass: entry_roots=%d after %lu ms", roots_ok,
                 (unsigned long)(GetTickCount() - t_entry));
            if (roots_ok) {
                last_entry_success = now;
                entry_seen = 1;
                if (roots.world != g_world) {
                    /* Poses, view mappings and every loot address belong to the
                     * previous scene; a recycled object address must not reuse
                     * its old anchor or receive a loot write. */
                    reset_scene_caches();
                    g_world = roots.world;
                    g_k_world = u_klass(roots.world);
                    InterlockedExchange64((volatile LONG64*)&g_views_updater, 0);
                    InterlockedExchange64((volatile LONG64*)&g_aim_updater, 0);
                    scene_job_abort(0);
                    g_cam_obj = 0;
                    last_battle_scan = now - 30000;
                    full = 1;
                }
                InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)roots.battle);
                InterlockedExchange64((volatile LONG64*)&g_battle_model,(LONG64)roots.battle_model);
                if (roots.camera) g_cam_obj = roots.camera;
            }
        }

        /* Re-validate the class after a scene change; cheap when it holds. A
         * miss here is time-boxed (collect_hits) and retried next cycle, so a
         * cold discovery cannot stall the worker or the read thread. */
        if (!g_k_char || !class_named(g_k_char, "BattleCharacterModel")) {
            uint64_t k = resolve_class("BattleCharacterModel");
            if (k) { g_k_char = k; full = 1; }
        }

        /* World objects are recycled during scene changes. Stop publishing the
         * old roster and locate the new one before reading characters again. */
        uint64_t world_class = 0;
        int world_invalid = !PL(g_world);
        if (!world_invalid && rr_read(g_world, &world_class, sizeof(world_class)))
            world_invalid = world_class != g_k_world;
        if (g_k_world && world_invalid) {
            /* Keep the old address as the hint: find_world_instance() looks
             * near it first instead of sweeping the heap. */
            uint64_t was = g_world;
            reset_scene_caches();
            g_cam_obj = 0;
            g_world = 0;
            if (PL(was)) g_saved_world = was;
            scene_job_abort(0);
            /* The sweep is rate-limited. entry_roots above is the fast path that
             * notices the next scene, and this pass may run inside a frame: a
             * heap walk every pass would hold the picture still for seconds. */
            if (!last_heap_world) last_heap_world = now - heap_world_wait;
            if (!g_no_threads && now - last_heap_world >= heap_world_wait) {
                DWORD t_heap = GetTickCount();
                last_heap_world = now;
                find_heap_regions();
                g_world = find_world_instance();
                last_full = GetTickCount();
                full = 0;
                /* A miss doubles the wait: this pass can run inside a frame, and a
                 * sweep that keeps finding nothing must not keep costing one. */
                heap_world_wait = g_world ? 20000u
                    : (heap_world_wait < 150000u ? heap_world_wait * 2u : 300000u);
                dlog("pass: heap world=%llX after %lu ms (next %lu)",
                     (unsigned long long)g_world, (unsigned long)(GetTickCount() - t_heap),
                     (unsigned long)heap_world_wait);
            }
        }

        if (full) {
            last_full = now;
            g_pump_step = "full";
            /* Region enumeration is a VAD walk (60-170 ms in the log). The
             * dictionary path does not need it, so the frame thread skips it
             * and keeps the regions resolved once at init. */
            if (!g_no_threads) find_heap_regions();   /* VAD walk + all regions */
            instance_scan(0, 0);
        } else if (PL(g_world)) {
            /* Membership refresh from the world dictionary. One pass over the
             * roster instead of rescanning the allocator regions that used to
             * hold characters, and a player who just streamed in appears on
             * the next pass rather than on the next 40 s full scan. */
            g_pump_step = "roster";
            cache_from_world();
        } else if (g_ninst_regions > 0) {
            /* Fast path: only the regions that held instances last time. */
            g_scan_idx = 0;
            int total = 0;
            for (int i = 0; i < g_ninst_regions; i++)
                total += scan_window(g_inst_regions[i].base,
                                     g_inst_regions[i].base + g_inst_regions[i].size);
            int limit = (total < RR_MAX_PLAYERS) ? total : RR_MAX_PLAYERS;
            int n = 0;
            for (int i = 0; i < limit; i++) {
                if (!g_stage[i].obj) continue;
                if (n != i) g_stage[n] = g_stage[i];
                n++;
            }
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)n);
            g_ncache = n;
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        } else {
            if (PL(g_world)) instance_scan(0, 0);
        }
        now = GetTickCount();
        if (PL(g_world) && now - last_hide_scan >= 500) {
            last_hide_scan = now;
            g_pump_step = "hide";
            cache_hide_objects();
        }
        if (!g_no_threads && !g_ncache && g_k_world && now - last_world_scan >= 2000 &&
            (!entry_seen || now - last_entry_success >= 12000) &&
            now - last_heap_world >= heap_world_wait) {
            last_world_scan = now;
            last_heap_world = now;
            find_heap_regions();
            uint64_t current = find_world_instance();
            if (PL(current) && current != g_world) {
                reset_scene_caches();
                g_world = current;
                instance_scan(0, 0);
                last_battle_scan = GetTickCount() - 30000;
                last_camera_scan = GetTickCount() - 5000;
            }
        }
        /* Optional world caches keep their own timers: a roster pass must not
         * starve loot or vehicles, and each of these is a bounded dictionary
         * walk (the multi-second stalls came from heap sweeps, which no longer
         * run here). */
        int scan_vehicles = br_get()->vehicle_chams || br_get()->show_vehicle_markers;
#ifdef RR_PORT_DIAGNOSTICS
        scan_vehicles |= br_get()->show_vehicles;
#endif
        if (scan_vehicles) {
            g_pump_step = "vehicles";
            cache_vehicles();
        }
        if ((br_get()->show_loot || br_get()->show_loot_nodes) &&
            now - last_loot_scan >= 2000) {
            last_loot_scan = now;
            g_pump_step = "loot";
            if (br_get()->show_loot) cache_loot(1);
            if (br_get()->show_loot_nodes) cache_loot(2);
        }

        if ((br_get()->show_containers || br_get()->show_doors || br_get()->show_dropped_loot || br_get()->show_vehicle_loot) &&
            now - last_markers_scan >= 2000) {
            last_markers_scan = now;
            g_pump_step = "markers";
            cache_world_markers();
        }
        /* Keep a separate timer: the item/rarity scan already uses last_loot_scan. */
        if ((br_get()->show_loot || br_get()->show_loot_nodes) &&
            now - last_loot_entities_scan >= 2000) {
            last_loot_entities_scan = now;
            g_pump_step = "lootents";
            cache_loot_entities();
        }

        /* Resolve the scene's slot table on the background worker, once per
         * world. Validate the world link whenever the cached object is used. */
        now = GetTickCount();
        if (PL(g_views_updater) && PL(g_battle) && !views_updater_valid(g_views_updater, g_battle)) {
            InterlockedExchange64((volatile LONG64*)&g_views_updater, 0);
            last_battle_scan = now - 5000;
        }
        if (PL(g_aim_updater) && (rr_u64(g_aim_updater + RR_OFF_AIM_BATTLE) != g_battle ||
            !class_named(rr_u64(g_aim_updater), "BattleAimTargetUpdater")))
            InterlockedExchange64((volatile LONG64*)&g_aim_updater, 0);
        if (!g_no_threads && PL(g_world) &&
            (!PL(g_battle) || rr_u64(g_battle + RR_OFF_BATTLE_WORLD) != g_world ||
             !PL(g_views_updater) || !PL(g_aim_updater)) &&
            now - last_battle_scan >= 5000 &&
            InterlockedCompareExchange(&g_battle_scan_busy, 1, 0) == 0) {
            last_battle_scan = now;
            BATTLE_SCAN* scan = (BATTLE_SCAN*)malloc(sizeof(*scan));
            if (scan) {
                scan->world = g_world; scan->battle = g_battle; scan->nregions = g_nregions;
                memcpy(scan->regions, g_regions, sizeof(RR_HEAP) * (size_t)g_nregions);
                /* The worker frees scan and clears the busy flag on every path. */
                HANDLE thread = rr_spawn(battle_scan_worker, scan);
                if (thread) CloseHandle(thread);
            } else InterlockedExchange(&g_battle_scan_busy, 0);
        }

        /* The active battle model owns the actual camera; a proximity scan can
         * otherwise select a dormant camera that happens to be nearby. */
        if (PL(g_views_updater) && PL(g_battle) &&
            views_updater_valid(g_views_updater, g_battle) && rr_u64(g_battle + RR_OFF_BATTLE_WORLD) == g_world) {
            uint64_t model = rr_u64(g_views_updater + RR_OFF_VIEWS_MODEL);
            uint64_t timing = rr_u64(model + 0x38);
            if (u_is(timing, "TimeModel")) {
                InterlockedExchange64(&g_time_model, (LONG64)timing);
                InterlockedExchange64(&g_time_world, (LONG64)g_world);
            }
            uint64_t scene_camera = rr_u64(model + RR_OFF_BATTLE_CAMERA);
            if (camera_validate(scene_camera)) g_cam_obj = scene_camera;
        }
        int camera_state = camera_near_local(g_cam_obj);
        now = GetTickCount();
        if (!g_no_threads && g_ncache && camera_state == 0 && now - last_camera_scan >= 5000) {
            last_camera_scan = now;
            g_pump_step = "camera";
            find_heap_regions(); /* scene changes can allocate new regions */
            g_cam_obj = find_camera_scan();
            camera_state = camera_near_local(g_cam_obj);
            if (camera_state == 1) runtime_save();
        }
        char msg[96];
        snprintf(msg, sizeof(msg), "characters=%d camera=%s ex=%ld [%s]", g_ncache,
                 camera_state == 1 ? "model" : "local",
                 (long)InterlockedCompareExchange(&g_ex_count, 0, 0),
                 g_dbg);
        set_status("%s", msg);
        return;                        /* one pass per pump */
    }
}

/* Standalone hosts keep the old thread; it paces the pass and returns to it. */
static DWORD WINAPI scan_worker(LPVOID p) {
    (void)p;
    for (;;) { scan_pass(); Sleep(10); }
    return 0;
}

/* One discovery pass, for a host that cannot own a thread. The pass itself is
 * bounded by design: no heap sweep runs here (the resumable scene job does the
 * searching in slices), only dictionary reads. */
void game_pump(void) {
    DWORD t0, dt;
    if (!g_no_threads) return;
    t0 = GetTickCount();
    g_pump_step = "job";
    scene_job_step(t0 + RR_PUMP_SLICE_MS);
    g_pump_step = "scan";
    scan_pass();
    dt = GetTickCount() - t0;
    if (dt >= 20)
        dlog("pump slow: %lu ms at %s", (unsigned long)dt, g_pump_step);
}

/* Camera scan. */

typedef struct { uint64_t lo, hi; volatile LONG found; uint64_t addr; } CAM_CTX;

static DWORD WINAPI cam_scan_thread(LPVOID param) {
    CAM_CTX* c = (CAM_CTX*)param;
    uint8_t buf[0x10000];
    for (uint64_t a = c->lo; a < c->hi; a += sizeof(buf)) {
        if (InterlockedCompareExchange(&c->found, 0, 0)) return 0;
        size_t n = (size_t)((c->hi - a) < sizeof(buf) ? (c->hi - a) : sizeof(buf));
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + 8 <= n; i += 8) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v != g_k_cam) continue;
            uint64_t p = a + i;
            if (camera_validate(p)) { c->addr = p; InterlockedExchange(&c->found, 1); return 0; }
        }
    }
    return 0;
}

static uint64_t find_camera_scan(void) {
    if (!g_k_cam) return 0;

    /* Use distance from the local player as a camera-selection heuristic to
     * reduce matches on dormant preview cameras.
     */
    float lp[3];
    int have_lp = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < g_ncache; i++) {
        if (!g_cache[i].local) continue;
        if (rr_read(g_cache[i].tr + RR_OFF_CTM_X, lp, sizeof(lp))) have_lp = 1;
        break;
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!have_lp) return 0;

    uint64_t best = 0;
    float best_d = 1e30f;
    static uint8_t buf[0x10000];
    /* The live camera usually shares the active world's heap neighborhood.
     * Search it first; fall back to all regions when it is elsewhere. */
    for (int pass = 0; pass < 2; ++pass) {
      uint64_t radius = 512ULL << 20;
      uint64_t near_lo = g_world > radius ? g_world - radius : 0;
      uint64_t near_hi = g_world + radius;
      for (int r = 0; r < g_nregions; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        if (pass == 0 && PL(g_world)) {
            if (lo < near_lo) lo = near_lo;
            if (hi > near_hi) hi = near_hi;
            if (lo >= hi) continue;
        } else if (pass == 0) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != g_k_cam) continue;
                uint64_t c = a + i;
                if (!camera_validate(c)) continue;
                float cp[3];
                if (!rr_read(c + RR_OFF_CAM_POS, cp, sizeof(cp))) continue;
                float d;
                if (have_lp) {
                    float dx = cp[0] - lp[0], dy = cp[1] - lp[1], dz = cp[2] - lp[2];
                    d = sqrtf(dx * dx + dy * dy + dz * dz);
                } else {
                    d = 0.0f;              /* no local entity: first valid wins */
                }
                if (d < best_d) { best_d = d; best = c; }
            }
        }
      }
      if (best && best_d < 30.0f) break;
    }
    if (best_d >= 30.0f) best = 0;
    if (best) snprintf(g_dbg, sizeof(g_dbg), "cam=%llX d=%.1f", (unsigned long long)best, best_d);
    return best;
}

/* World/dictionary. */
/* The authoritative roster is WorldEntitiesModel._battleCharacters (+0x18).
 * Scanning for character objects also finds the pre-allocated "not spawned"
 * set, which reads as markers on people who are not in the world. */

static int dict_looks_valid(uint64_t dict) {
    if (!PL(dict)) return 0;
    uint64_t k = u_klass(dict);
    if (!PL(k)) return 0;
    char nm[64];
    if (!u_class_name(k, nm, sizeof(nm))) return 0;
    return strstr(nm, "Dictionary") != NULL;
}

/* Read a class's field table and look for a field name. Il2CppClass.fields is
 * at +0x80, the field count is the low word at +0x120 and FieldInfo has a 0x20
 * stride with the name at +0x00. This identifies a class from metadata alone. */
static int class_has_field(uint64_t klass, const char* want) {
    if (!PL(klass)) return 0;
    uint64_t fields = rr_u64(klass + 0x80);
    if (!PL(fields)) return 0;
    int count = (int)(rr_u32(klass + 0x120) & 0xFFFFu);
    if (count <= 0 || count > 512) count = 128;
    for (int i = 0; i < count; ++i) {
        uint64_t np = rr_u64(fields + (uint64_t)i * 0x20);
        if (!PL(np)) break;
        char name[96] = {0};
        if (rr_cstr(np, name, sizeof(name)) <= 0) break;
        unsigned char c0 = (unsigned char)name[0];
        if (c0 < 0x20 || c0 > 0x7E) break;
        /* Property fields appear as compiler-generated backing fields such as
         * "<Transform>k__BackingField", so match the stem rather than the exact
         * name. */
        if (strstr(name, want)) return 1;
    }
    return 0;
}

static int probe_world_class(uint64_t klass) {
    /* Static metadata check instead of hunting for an instance. The previous
     * full-address-space sweep took tens of seconds on a cold process and ran
     * once per candidate class. The field names uniquely identify the model. */
    char nm[128] = {0};
    u_class_name(klass, nm, sizeof(nm));
    int name_ok = _stricmp(nm, "WorldEntitiesModel") == 0;
    int battles = class_has_field(klass, "_battleCharacters");
    int others = class_has_field(klass, "_vehicles") || class_has_field(klass, "_loots");
    if (!(name_ok && battles && others)) {
        dlog("probe_world reject 0x%llX name='%s' fields=0x%llX count=%d bc=%d o=%d",
             (unsigned long long)klass, nm, (unsigned long long)rr_u64(klass + 0x80),
             (int)(rr_u32(klass + 0x120) & 0xFFFFu), battles, others);
        return 0;
    }
    return 1;
}

static uint64_t il2cpp_api_class(const char* ns, const char* name);
static uint64_t il2cpp_api_class_scan(const char* want);
static void il2cpp_api_init(void);

static uint64_t resolve_world_class(void) {
    uint64_t k;
    /* The field-table probe cannot see a class the runtime has not initialised
     * yet: fields stays null and the count reads 0, which is exactly the state
     * of a world model before the first match. That is why six candidates were
     * rejected here and the world class never resolved. Ask il2cpp directly
     * first; the string scan below stays as the fallback for a stripped build. */
    il2cpp_api_init();
    k = il2cpp_api_class("", "WorldEntitiesModel");
    if (!k) k = il2cpp_api_class_scan("WorldEntitiesModel");
    if (k) return k;
    collect_hits("WorldEntitiesModel");
    dlog("resolve_world hits=%ld", (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS));
    if (!g_nhits) return 0;
    collect_candidates("WorldEntitiesModel");
    dlog("resolve_world cands=%d", g_ncands);
    for (int i = 0; i < g_ncands; i++)
        if (probe_world_class(g_cands[i])) return g_cands[i];
    dlog("resolve_world no candidate accepted");
    return 0;
}

/* Scan one address range for a world instance. Split out so the hinted pass
 * below reuses exactly the same validation rather than keeping a second copy. */
/* Overall deadline for one world resolution attempt. Each stage shares it, so
 * a scene change cannot hold the worker through several full sweeps. */
static DWORD g_world_scan_deadline = 0;
/* Next address of the fallback sweep, so attempts resume instead of restarting. */
static uint64_t g_world_scan_next = 0;
/* Region-based fallback: address gaps between regions (including the DLL space
 * near the top of the address range) would otherwise be walked 64 MB at a time
 * and the sweep would never reach the game's heaps. */
static volatile LONG g_world_region_cursor = 0;
static uint64_t      g_world_slice_off = 0;

typedef struct {
    volatile LONG stop;
    volatile LONG found;
    uint64_t      result;
    volatile LONG best_live;
    uint64_t      best;
    DWORD         deadline;
} WORLD_SCAN;

typedef struct { WORLD_SCAN* shared; uint64_t lo, hi; } WORLD_RANGE;

static DWORD WINAPI world_scan_thread(LPVOID arg) {
    WORLD_RANGE* r = (WORLD_RANGE*)arg;
    WORLD_SCAN* s = r->shared;
    uint8_t buf[0x10000];
    for (uint64_t a = r->lo; a < r->hi; a += sizeof(buf)) {
        if (InterlockedCompareExchange(&s->stop, 0, 0)) break;
        if (s->deadline && (DWORD)GetTickCount() > s->deadline) break;
        size_t sz = (size_t)((r->hi - a) < sizeof(buf) ? (r->hi - a) : sizeof(buf));
        if (!rr_read(a, buf, sz)) continue;
        for (size_t i = 0; i + 8 <= sz; i += 8) {
            uint64_t v;
            memcpy(&v, buf + i, 8);
            if (v != g_k_world) continue;
            uint64_t w = a + i;
            uint64_t dict = rr_u64(w + RR_OFF_WEM_BATTLE_CHARS);
            if (!dict_looks_valid(dict)) continue;
            int n = 0, stride = 0, live = 0, has_local = 0;
            uint64_t entries = 0;
            if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) continue;
            for (int k = 0; k < n; ++k) {
                uint64_t obj = rr_u64(entries + (uint64_t)k * stride + 0x10);
                if (!PL(obj) || rr_u64(obj) != g_k_char) continue;
                ++live;
                if (PL(rr_u64(obj + RR_OFF_CHAR_PBM))) has_local = 1;
            }
            if (has_local) {
                if (InterlockedCompareExchange(&s->found, 1, 0) == 0) s->result = w;
                InterlockedExchange(&s->stop, 1);
                return 0;
            }
            if (live > s->best_live) { s->best_live = live; s->best = w; }
        }
    }
    return 0;
}

/* Search one range in parallel. Only a world with a confirmed local player is
 * accepted, matching the previous behaviour; the deadline keeps a scene change
 * from blocking the worker for the whole heap span. */
static uint64_t world_scan_range(uint64_t lo, uint64_t hi) {
    if (!g_k_world || hi <= lo) return 0;
    WORLD_SCAN shared;
    memset(&shared, 0, sizeof(shared));
    shared.deadline = g_world_scan_deadline ? g_world_scan_deadline
                                            : GetTickCount() + 2500;

    for (int r = 0; r < g_nregions && !shared.found; r++) {
        if (g_regions[r].size < 0x1000) continue;
        uint64_t rlo = g_regions[r].base, rhi = rlo + g_regions[r].size;
        if (rhi <= lo || rlo >= hi) continue;
        uint64_t a0 = (rlo > lo ? rlo : lo) & ~(uint64_t)7;
        uint64_t a1 = rhi < hi ? rhi : hi;
        if (a1 <= a0) continue;

        if (a1 - a0 < 0x200000) {
            WORLD_RANGE one = { &shared, a0, a1 };
            world_scan_thread(&one);
            continue;
        }
        uint64_t span = (a1 - a0) / SCAN_THREADS;
        if (span < 0x10000) span = 0x10000;
        WORLD_RANGE parts[SCAN_THREADS];
        HANDLE th[SCAN_THREADS];
        for (int i = 0; i < SCAN_THREADS; i++) {
            parts[i].shared = &shared;
            parts[i].lo = a0 + span * (uint64_t)i;
            parts[i].hi = (i == SCAN_THREADS - 1) ? a1 : a0 + span * (uint64_t)(i + 1);
            th[i] = rr_spawn(world_scan_thread, &parts[i]);
        }
        if (!g_no_threads) {
            WaitForMultipleObjects(SCAN_THREADS, th, TRUE, INFINITE);
            for (int i = 0; i < SCAN_THREADS; i++) CloseHandle(th[i]);
        }
    }
    if (shared.found) return shared.result;
    return 0;
}

static uint64_t find_world_instance(void) {
    if (!g_k_world) return 0;
    /* One attempt is bounded so the scan worker keeps publishing; a missed
     * scene is retried on the next cycle instead of stalling the overlay. */
    g_world_scan_deadline = GetTickCount() + 3000;
    /* Only trust the saved address when it came from this same process: after
     * a game restart it is a stale pointer into a dead heap and the window
     * sweep would be wasted work. */
    uint64_t hint = PL(g_world) ? g_world
                                : (g_saved_pid == g_rr_pid ? g_saved_world : 0);
    if (PL(hint)) {
        const uint64_t window = 0x08000000ull;   /* 128 MB either side */
        uint64_t lo = hint > window ? hint - window : 0;
        uint64_t found = world_scan_range(lo, hint + window);
        if (found) return found;

        /* Arena walk: the replacement scene usually lands in the same or an
         * adjacent 256 MB arena rather than anywhere in the address space. */
        const uint64_t arena = 0x10000000ull;
        uint64_t base = hint & ~(arena - 1);
        for (int ring = 1; ring <= 4; ++ring) {
            if ((DWORD)GetTickCount() > g_world_scan_deadline) return 0;
            for (int dir = -1; dir <= 1; dir += 2) {
                uint64_t a = base + (uint64_t)dir * (uint64_t)ring * arena;
                if (a < 0x10000) continue;
                found = world_scan_range(a, a + arena);
                if (found) return found;
            }
        }
    }
    if ((DWORD)GetTickCount() > g_world_scan_deadline) return 0;
    uint64_t lo = ~(uint64_t)0, hi = 0;
    for (int r = 0; r < g_nregions; r++) {
        if (g_regions[r].size < 0x1000) continue;
        if (g_regions[r].base < lo) lo = g_regions[r].base;
        uint64_t end = g_regions[r].base + g_regions[r].size;
        if (end > hi) hi = end;
    }
    if (hi <= lo) return 0;

    /* Resume the region sweep where the previous attempt stopped. Only mapped
     * regions are visited, and each is scanned in 64 MB slices so a large heap
     * cannot blow the budget. */
    (void)lo; (void)hi;
    if (g_nregions <= 0) return 0;
    int start = (int)((DWORD)InterlockedCompareExchange(&g_world_region_cursor, 0, 0)
                      % (DWORD)g_nregions);
    uint64_t off = g_world_slice_off;
    for (int n = 0; n < g_nregions; n++) {
        int idx = (start + n) % g_nregions;
        uint64_t base = g_regions[idx].base, size = g_regions[idx].size;
        if (size < 0x1000) continue;
        if (idx != start) off = 0;
        while (off < size) {
            uint64_t b = off + 0x4000000ULL;    /* 64 MB slice */
            if (b > size) b = size;
            uint64_t found = world_scan_range(base + off, base + b);
            if (found) {
                InterlockedExchange(&g_world_region_cursor, 0);
                g_world_slice_off = 0;
                return found;
            }
            if ((DWORD)GetTickCount() > g_world_scan_deadline) {
                InterlockedExchange(&g_world_region_cursor, idx);
                g_world_slice_off = off;        /* retry this slice next time */
                return 0;
            }
            off = b;
            g_world_slice_off = off;
        }
        off = 0;
        g_world_slice_off = 0;
        InterlockedExchange(&g_world_region_cursor, (LONG)((idx + 1) % g_nregions));
    }
    InterlockedExchange(&g_world_region_cursor, 0);
    g_world_slice_off = 0;
    return 0;
}

/* Fill the cache from the roster dictionary. */
/* Battle scene entities. */
/* BattleEntitiesModel is the scene-level container: it holds the entity map at
 * +0x50, a reference to the world entities model at +0x60 and the local player
 * at +0xD0. Reading that map avoids depending on which WorldEntitiesModel
 * instance happens to be current. */
static uint64_t g_k_battle = 0;

static int views_updater_valid(uint64_t updater, uint64_t battle) {
    if (!PL(updater) || !PL(battle) || rr_u64(updater + RR_OFF_VIEWS_BATTLE) != battle ||
        !class_named(rr_u64(updater), "BattleEntitiesUpdater")) return 0;
    uint64_t model=rr_u64(updater+RR_OFF_VIEWS_MODEL);
    if (!PL(model) || !class_named(rr_u64(model), "BattleModel") || rr_u64(model+RR_OFF_BATTLE_ENTITIES)!=battle) return 0;
    uint64_t aim=rr_u64(model+RR_OFF_BATTLE_AIM);
    return PL(aim) && class_named(rr_u64(aim), "AimTargetModel");
}

typedef struct { uint64_t needle, world, result; int updater; volatile LONG found; } SCENE_SEARCH;
typedef struct { SCENE_SEARCH* shared; uint64_t lo, hi; } SCENE_RANGE;
static DWORD WINAPI scene_search_thread(LPVOID arg) {
    SCENE_RANGE* range=(SCENE_RANGE*)arg; SCENE_SEARCH* q=range->shared;
    uint8_t buf[0x10000];
    for (uint64_t a=range->lo; a<range->hi; a+=sizeof(buf)) {
        if (InterlockedCompareExchange(&q->found,0,0) || q->world!=g_world) break;
        size_t n=(size_t)((range->hi-a)<sizeof(buf)?range->hi-a:sizeof(buf));
        if (!rr_read(a,buf,n)) continue;
        for (size_t i=0;i+8<=n;i+=8) {
            uint64_t value; memcpy(&value,buf+i,8);
            uint64_t off=q->updater==2?RR_OFF_AIM_BATTLE:(q->updater?RR_OFF_VIEWS_BATTLE:RR_OFF_BATTLE_WORLD);
            if (value!=q->needle || a+i<off) continue;
            uint64_t obj=a+i-off;
            int valid=q->updater==2 ? (class_named(rr_u64(obj),"BattleAimTargetUpdater") &&
                                      class_named(rr_u64(rr_u64(obj+RR_OFF_AIM_BRAIN)),"CinemachineBrain"))
                : q->updater ? (views_updater_valid(obj,q->needle) && PL(rr_u64(obj+RR_OFF_VIEWS_CHARACTERS)))
                : (class_named(rr_u64(obj),"BattleEntitiesModel") && PL(rr_u64(obj+RR_OFF_BATTLE_SLOTS)));
            if (valid && q->world==g_world && InterlockedCompareExchange(&q->found,1,0)==0) { q->result=obj; return 0; }
        }
    }
    return 0;
}
static uint64_t scene_search(const BATTLE_SCAN* scan, uint64_t needle, int updater) {
    if (!PL(needle)) return 0;
    for (int pass=0;pass<2;++pass) for (int r=0;r<scan->nregions;++r) {
        uint64_t lo=scan->regions[r].base, hi=lo+scan->regions[r].size;
        uint64_t nearlo=needle>0x40000000ULL?needle-0x40000000ULL:0, nearhi=needle+0x40000000ULL;
        if (pass==0) { if (lo<nearlo) lo=nearlo; if (hi>nearhi) hi=nearhi; }
        else if (lo>=nearlo && hi<=nearhi) continue;
        if (hi<=lo || hi-lo<8) continue;
        SCENE_SEARCH q={0}; q.needle=needle; q.world=scan->world; q.updater=updater;
        if (hi-lo < 0x100000) {
            SCENE_RANGE one={&q,lo,hi}; scene_search_thread(&one);
            if (q.result) return q.result;
            if (scan->world!=g_world) return 0;
            continue;
        }
        SCENE_RANGE ranges[SCAN_THREADS]; HANDLE threads[SCAN_THREADS]={0};
        uint64_t words=(hi-lo)/8;
        for (int i=0;i<SCAN_THREADS;++i) {
            ranges[i].shared=&q; ranges[i].lo=lo+(words*(uint64_t)i/SCAN_THREADS)*8;
            ranges[i].hi=lo+(words*(uint64_t)(i+1)/SCAN_THREADS)*8;
            threads[i]=rr_spawn(scene_search_thread,&ranges[i]);
        }
        for (int i=0;i<SCAN_THREADS;++i) if (threads[i]) { WaitForSingleObject(threads[i],INFINITE); CloseHandle(threads[i]); }
        if (q.result) return q.result;
        if (scan->world!=g_world) return 0;
    }
    return 0;
}
static uint64_t find_battle_for_world(const BATTLE_SCAN* scan) { return scene_search(scan,scan->world,0); }
static uint64_t find_views_updater(const BATTLE_SCAN* scan, uint64_t battle) { return scene_search(scan,battle,1); }

/* ---- resumable scene search ---------------------------------------------
 * scene_search() above is a full sweep: pass 0 covers the gigabyte around the
 * needle, pass 1 the rest of the heap. Called from the Present hook that
 * sweep holds the picture for seconds at exactly the moments a location is
 * loading. The in-process host therefore advances the identical search here
 * in short slices, resuming at the last region and address, and publishes a
 * candidate only after its class and owner validate.
 *
 * Stage 1 finds the battle model, 2 the BattleEntitiesUpdater (camera, time),
 * 3 the BattleAimTargetUpdater (Cinemachine brain used by the camera aim).
 */
typedef struct {
    int      active;
    int      stage;      /* 0 idle, 1 battle, 2 views, 3 aim */
    int      pass;       /* 0 near window, 1 rest of the heap */
    int      region;     /* next region index */
    uint64_t addr;       /* first unread address, 0 = region not started */
    uint64_t needle;
    uint64_t world;
    DWORD    retry_at;   /* earliest next start after a dry sweep */
} SCENE_JOB;

static SCENE_JOB g_scene_job;

static void scene_job_abort(DWORD retry_ms) {
    g_scene_job.active = 0;
    g_scene_job.stage = 0;
    g_scene_job.pass = 0;
    g_scene_job.region = 0;
    g_scene_job.addr = 0;
    g_scene_job.needle = 0;
    g_scene_job.retry_at = GetTickCount() + retry_ms;
}

/* The stage whose object is still missing, or 0 when everything validates.
 * A stage is only requested while a feature that reads it is on: with aim,
 * skeletons and chams all off, the two updaters are dead weight and a sweep
 * would tax every frame for nothing. Turning the feature on starts the search
 * on the next frame. */
static int scene_job_needed(void) {
    if (!PL(g_world)) return 0;
    /* An empty roster draws nothing, so no consumer reads the views; menus and
     * loading screens therefore never start a sweep. */
    if (g_ncache == 0) return 0;
    if (!PL(g_battle) || rr_u64(g_battle + RR_OFF_BATTLE_WORLD) != g_world) return 1;
    if ((br_get()->show_skeleton || br_get()->cham_on ||
         br_get()->vehicle_chams || br_get()->aim_enabled) &&
        !views_updater_valid(g_views_updater, g_battle)) return 2;
    /* The ESP needs the brain lens too, and the payload runs with threads off,
     * so the aim updater is the only route to CinemachineBrain. */
    const int esp_on = br_get()->enabled || br_get()->show_box ||
                       br_get()->show_skeleton || br_get()->show_name ||
                       br_get()->cham_on || br_get()->vehicle_chams;
    if ((br_get()->aim_enabled || br_get()->trigger_enabled || esp_on) &&
        (!PL(g_aim_updater) || rr_u64(g_aim_updater + RR_OFF_AIM_BATTLE) != g_battle ||
         !class_named(rr_u64(g_aim_updater), "BattleAimTargetUpdater"))) return 3;
    return 0;
}

static void scene_job_begin(int stage) {
    SCENE_JOB* j = &g_scene_job;
    j->active = 1;
    j->stage = stage;
    j->pass = 0;
    j->region = 0;
    j->addr = 0;
    j->needle = (stage == 1) ? g_world : g_battle;
    j->world = g_world;
    j->retry_at = 0;
    dlog("scene job: stage=%d needle=0x%llX regions=%d",
         stage, (unsigned long long)j->needle, g_nregions);
}

/* Public from the game thread: called once per presented frame. */
static void scene_job_publish(int stage, uint64_t found) {
    if (stage == 1) InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)found);
    else if (stage == 2) InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)found);
    else InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)found);
    dlog("scene job: stage=%d found=0x%llX", stage, (unsigned long long)found);
    scene_job_abort(0);
}

/* Scan [lo, hi) until the deadline. Returns a validated candidate, or 0 with
 * job->addr holding the next unread address (0 when the range is done). */
static uint64_t scene_job_scan(SCENE_JOB* j, uint64_t lo, uint64_t hi, DWORD deadline) {
    uint8_t buf[0x10000];
    const uint64_t off = (j->stage == 3) ? RR_OFF_AIM_BATTLE :
                         (j->stage == 2) ? RR_OFF_VIEWS_BATTLE : RR_OFF_BATTLE_WORLD;
    while (lo < hi) {
        if ((LONG)(GetTickCount() - deadline) >= 0) { j->addr = lo; return 0; }
        size_t n = (size_t)((hi - lo) < sizeof(buf) ? (hi - lo) : sizeof(buf));
        if (rr_read(lo, buf, n)) {
            for (size_t i = 0; i + 8 <= n; i += 8) {
                uint64_t value;
                /* The hit validation costs several reads, and a chunk can hold
                 * an array of references to the needle; keep the slice honest
                 * instead of trusting the 64 KB grain alone. */
                if ((i & 0xFFFu) == 0 && (LONG)(GetTickCount() - deadline) >= 0) {
                    j->addr = lo + i;
                    return 0;
                }
                memcpy(&value, buf + i, 8);
                if (value != j->needle || lo + i < off) continue;
                uint64_t obj = lo + i - off;
                int valid = j->stage == 3
                    ? (class_named(rr_u64(obj), "BattleAimTargetUpdater") &&
                       class_named(rr_u64(rr_u64(obj + RR_OFF_AIM_BRAIN)), "CinemachineBrain"))
                    : j->stage == 2
                    ? (views_updater_valid(obj, j->needle) && PL(rr_u64(obj + RR_OFF_VIEWS_CHARACTERS)))
                    : (class_named(rr_u64(obj), "BattleEntitiesModel") && PL(rr_u64(obj + RR_OFF_BATTLE_SLOTS)));
                if (valid && j->world == g_world) return obj;
            }
        }
        lo += n;
    }
    j->addr = 0;
    return 0;
}

static void scene_job_step(DWORD deadline) {
    SCENE_JOB* j = &g_scene_job;
    DWORD now = GetTickCount();

    if (j->active && (j->world != g_world || !PL(j->needle))) scene_job_abort(0);
    if (!j->active) {
        if ((LONG)(now - j->retry_at) < 0) return;
        int stage = scene_job_needed();
        if (!stage) return;
        scene_job_begin(stage);
    } else if (j->stage != scene_job_needed()) {
        /* Resolved by another route while the slice was pending. */
        scene_job_abort(0);
        return;
    }

    const uint64_t nearlo = j->needle > 0x40000000ULL ? j->needle - 0x40000000ULL : 0;
    const uint64_t nearhi = j->needle + 0x40000000ULL;
    while (j->region < g_nregions) {
        uint64_t lo = g_regions[j->region].base;
        uint64_t hi = lo + g_regions[j->region].size;
        if (j->pass == 0) { if (lo < nearlo) lo = nearlo; if (hi > nearhi) hi = nearhi; }
        else if (lo >= nearlo && hi <= nearhi) { ++j->region; j->addr = 0; continue; }
        if (hi <= lo || hi - lo < 8) { ++j->region; j->addr = 0; continue; }
        if (!j->addr || j->addr < lo || j->addr >= hi) j->addr = lo;
        uint64_t found = scene_job_scan(j, j->addr, hi, deadline);
        if (found) { scene_job_publish(j->stage, found); return; }
        if (j->addr) return;                         /* out of time */
        ++j->region;
        j->addr = 0;
        if ((LONG)(GetTickCount() - deadline) >= 0) return;
    }
    if (j->pass == 0) { j->pass = 1; j->region = 0; j->addr = 0; return; }
    /* A dry sweep means the object is not resident (or moved out of the
     * region list). Back off instead of taxing every frame. */
    dlog("scene job: stage=%d not found in %d regions", j->stage, g_nregions);
    scene_job_abort(15000);
}

static DWORD WINAPI battle_scan_worker(LPVOID p) {
    BATTLE_SCAN* scan = (BATTLE_SCAN*)p;
    uint64_t battle = scan->battle;
    if (!PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != scan->world)
        battle = find_battle_for_world(scan);
    if (battle && scan->world == g_world) {
        InterlockedExchange64((volatile LONG64*)&g_battle, (LONG64)battle);
        uint64_t updater = find_views_updater(scan, battle);
        if (updater && scan->world == g_world && battle == g_battle)
            InterlockedExchange64((volatile LONG64*)&g_views_updater, (LONG64)updater);
        uint64_t aim = scene_search(scan, battle, 2);
        if (aim && scan->world == g_world && battle == g_battle)
            InterlockedExchange64((volatile LONG64*)&g_aim_updater, (LONG64)aim);
    }
    free(scan);
    InterlockedExchange(&g_battle_scan_busy, 0);
    return 0;
}

/* Match both entity IDs before using the roster identity. */
/* World NPC-description membership distinguishes NPCs from remote players. */
static void cache_roster_npcs(ENT_CACHE* stage, int count) {
    uint64_t world=g_world, entries=0;
    int n=0,stride=0;
    for(int i=0;i<count;++i)stage[i].is_npc=rr_role_category(stage[i].role)==RR_ROLE_NPC;
    if(!PL(world)||rr_u64(world)!=g_k_world ||
       !u_dict(rr_u64(world+RR_OFF_WEM_NPC_DESCRIPTIONS),&n,&entries,&stride) ||
       n<=0 || n>4096 || stride!=0x18)return;
    static uint8_t rows[0x10000];
    const int capacity=(int)(sizeof(rows)/0x18);
    for(int base=0;base<n;base+=capacity) {
        int take=n-base<capacity?n-base:capacity;
        if(!rr_read(entries+(uint64_t)base*0x18,rows,(size_t)take*0x18))return;
        for(int i=0;i<take;++i) {
            int32_t hash,id;uint64_t desc;
            memcpy(&hash,rows+(size_t)i*0x18,4);memcpy(&id,rows+(size_t)i*0x18+8,4);
            memcpy(&desc,rows+(size_t)i*0x18+0x10,8);
            if(hash<0 || (!u_is(desc,"LocationNpcDescription") && !u_is(desc,"LocationVigilantNpcDescription")))continue;
            for(int j=0;j<count;++j)if(stage[j].id==id)stage[j].is_npc=1;
        }
    }
    if(world!=g_world || rr_u64(world)!=g_k_world)
        for(int i=0;i<count;++i)stage[i].is_npc=rr_role_category(stage[i].role)==RR_ROLE_NPC;
}

/* Party membership comes from the local party's actual member entity IDs. */
static void cache_roster_party(ENT_CACHE* stage, int count) {
    for(int i=0;i<count;++i)stage[i].in_party=0;
    uint64_t world=g_world, model=g_battle_model;
    if(!PL(world) || rr_u64(world)!=g_k_world || !u_is(model,"BattleModel"))return;
    uint64_t access=rr_u64(model+RR_OFF_BATTLE_PARTY_ACCESS);
    if(!u_is(access,"ClientPartyMemberAccessModel") || rr_u64(access+RR_OFF_PARTY_ACCESS_WORLD)!=world)return;
    uint64_t party=rr_u64(access+RR_OFF_PARTY_ACCESS_MODEL);
    uint8_t has_group=0;
    if(!u_is(party,"PartyModel") || !rr_read(party+RR_OFF_PARTY_HAS_GROUP,&has_group,1) || has_group!=1)return;
    uint64_t dict=rr_u64(party+RR_OFF_PARTY_ACTUAL_MEMBERS), entries=0;
    int n=0,stride=0;
    if(!u_dict(dict,&n,&entries,&stride) || n<0 || n>512 || stride!=0x18)return;
    for(int i=0;i<n;++i) {
        uint8_t row[0x18];int32_t hash;uint64_t member;int64_t public_id;
        if(!rr_read(entries+(uint64_t)i*0x18,row,sizeof(row)))break;
        memcpy(&hash,row,4);memcpy(&public_id,row+8,8);memcpy(&member,row+0x10,8);
        if(hash<0 || !u_is(member,"PartyMemberModel"))continue;
        uint64_t data=rr_u64(member+RR_OFF_PARTY_MEMBER_DATA);
        uint64_t value=u_is(data,"BattlePartyMemberData")?rr_u64(data+RR_OFF_PARTY_MEMBER_ENTITY):0;
        int32_t id=-1;
        if((!u_is(value,"IntData") && !u_is(value,"BattleEntityIdData")) || !rr_read(value+RR_OFF_PRIM_VALUE,&id,sizeof(id)) || id<0)continue;
        for(int j=0;j<count;++j)if(stage[j].id==id && public_id>0 && stage[j].public_id==public_id)stage[j].in_party=1;
    }
    if(world!=g_world || model!=g_battle_model || rr_u64(access+RR_OFF_PARTY_ACCESS_MODEL)!=party ||
       !rr_read(party+RR_OFF_PARTY_HAS_GROUP,&has_group,1) || has_group!=1)
        for(int i=0;i<count;++i)stage[i].in_party=0;
}

static void cache_roster_identity(ENT_CACHE* stage, int count) {
    for(int i=0;i<count;++i){stage[i].public_id=0;stage[i].in_party=0;}
    cache_roster_npcs(stage,count);
    uint64_t battle = g_battle;
    if (!PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world) return;
    uint64_t slots = rr_u64(battle + RR_OFF_BATTLE_SLOTS);
    uint64_t dict = PL(slots) ? rr_u64(slots + 0x18) : 0;
    int n = 0, stride = 0; uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) return;
    for (int i = 0; i < n; ++i) {
        uint8_t e[0x18];
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof(e))) continue;
        int32_t key; uint64_t slot;
        memcpy(&key, e + 8, 4); memcpy(&slot, e + 0x10, 8);
        if (!PL(slot)) continue;
        int j; for (j = 0; j < count && stage[j].id != key; ++j) {}
        if (j == count) continue;
        uint64_t data = rr_u64(slot + 0x10);
        uint64_t idref = PL(data) ? rr_u64(data + 0x20) : 0;
        int32_t id = -1;
        if (!PL(idref) || !rr_read(idref + 0x18, &id, sizeof(id)) || id != key) continue;
        uint64_t public_data=u_is(data,"BattleCharacterSlotData")?rr_u64(data+RR_OFF_SLOT_PUBLIC_ID):0;
        int64_t public_id=0;
        if(PL(public_data) && PL(rr_u64(public_data)) && rr_read(public_data+RR_OFF_PRIM_VALUE,&public_id,sizeof(public_id)) && public_id>0)
            stage[j].public_id=public_id;
        uint64_t str = rr_u64(slot + RR_OFF_SLOT_NICKNAME);
        if (PL(str)) u_string(str, stage[j].name, sizeof(stage[j].name));
        uint64_t ref = rr_u64(data + RR_OFF_SLOT_CLAN_TAG);
        str = PL(ref) ? rr_u64(ref + RR_OFF_REF_VALUE) : 0;
        if (PL(str)) u_string(str, stage[j].clan_tag, sizeof(stage[j].clan_tag));
    }
    cache_roster_party(stage,count);
}

/* Link each roster ID to its character view and the four animated transforms
 * explicitly exposed by the head and torso view components. */
static void cache_mesh_views(ENT_CACHE* stage, int count) {
    static ENT_CACHE previous[RR_MAX_PLAYERS];
    int previous_count=0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    previous_count=g_ncache;
    if (previous_count>0) memcpy(previous,g_cache,(size_t)previous_count*sizeof(previous[0]));
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    uint64_t updater = g_views_updater, battle = g_battle;
    if (!views_updater_valid(updater, battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != g_world) goto retain;
    uint64_t dict = rr_u64(updater + RR_OFF_VIEWS_CHARACTERS), entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n > 4096 || stride != 0x18) goto retain;
    for (int i = 0; i < n; ++i) {
        uint8_t e[0x18]; int32_t key; uint64_t view;
        if (!rr_read(entries + (uint64_t)i * 0x18, e, sizeof(e))) continue;
        memcpy(&key, e + 8, 4); memcpy(&view, e + 0x10, 8);
        if (!PL(view)) continue;
        int j; for (j = 0; j < count && stage[j].id != key; ++j) {}
        if (j == count || !class_named(rr_u64(view), "BattleCharacterEntityView")) continue;
        uint64_t anim = rr_u64(view + 0x28);
        uint64_t head = PL(anim) ? rr_u64(anim + 0x28) : 0;
        uint64_t torso = PL(anim) ? rr_u64(anim + 0x30) : 0;
        if (!PL(head) || !PL(torso)) continue;
        uint64_t transforms[5] = { rr_u64(head + 0x28), rr_u64(head + 0x20),
                                   rr_u64(torso + 0x30), rr_u64(torso + 0x28), rr_u64(torso + 0x20) };
        uint64_t hierarchy = 0, natives[5]; int indices[5]; int ok = 1;
        for (int k = 0; k < 5; ++k) {
            uint64_t native = PL(transforms[k]) ? rr_u64(transforms[k] + 0x10) : 0;
            uint64_t h = PL(native) ? rr_u64(native + 0x28) : 0;
            int idx = PL(native) ? rr_i32(native + 0x30) : -1;
            int capacity=PL(h)?rr_i32(h+0x10):0;
            uint64_t pointers=PL(h)?rr_u64(h+0x30):0;
            if (!PL(h) || (k && h != hierarchy) || capacity<1 || capacity>2048 || idx<0 || idx>=capacity ||
                !PL(pointers) || rr_u64(pointers+(uint64_t)idx*8)!=native) { ok = 0; break; }
            hierarchy = h; indices[k] = idx; natives[k]=native;
        }
        if (ok) {
            stage[j].mesh_h = hierarchy; memcpy(stage[j].mesh_idx, indices, sizeof(indices));
            memcpy(stage[j].mesh_native,natives,sizeof(natives));
            stage[j].mesh_view_at = GetTickCount();
            if ((br_get()->show_skeleton || br_get()->cham_on || br_get()->aim_enabled) && (!stage[j].local || br_get()->show_self)) {
                const ENT_CACHE* old=NULL;
                for (int q=0;q<previous_count;++q)
                    if (previous[q].obj==stage[j].obj && previous[q].mesh_h==hierarchy && previous[q].cham_ready) { old=&previous[q]; break; }
                cache_cham_rig(&stage[j],old);
            }
        }
    }
retain:
    /* A partial dictionary/rig refresh should not make a rendered character
     * jump back to its 20 Hz network position. Retain only a recent mapping
     * for the same object and verify all native slots before reusing it. */
    for (int j=0; j<count; ++j) {
        if (stage[j].mesh_h && stage[j].cham_ready) continue;
        for (int q=0; q<previous_count; ++q) {
            const ENT_CACHE* old=&previous[q];
            if (old->obj!=stage[j].obj || old->id!=stage[j].id ||
                !old->mesh_view_at || GetTickCount()-old->mesh_view_at>1500 || !PL(old->mesh_h)) continue;
            if (stage[j].mesh_h && (stage[j].mesh_h!=old->mesh_h ||
                stage[j].mesh_native[0]!=old->mesh_native[0])) break;
            int capacity=rr_i32(old->mesh_h+0x10);
            uint64_t slots=rr_u64(old->mesh_h+0x30);
            if (capacity<1 || capacity>2048 || !PL(slots)) break;
            int valid=1;
            for (int k=0; k<5; ++k) {
                int idx=old->mesh_idx[k];
                if (idx<0 || idx>=capacity || !PL(old->mesh_native[k]) ||
                    rr_u64(slots+(uint64_t)idx*8)!=old->mesh_native[k]) { valid=0; break; }
            }
            if (!valid) break;
            if (!stage[j].mesh_h) {
                stage[j].mesh_h=old->mesh_h;
                memcpy(stage[j].mesh_idx,old->mesh_idx,sizeof(old->mesh_idx));
                memcpy(stage[j].mesh_native,old->mesh_native,sizeof(old->mesh_native));
                stage[j].mesh_view_at=old->mesh_view_at;
            }
            if (old->cham_ready) {
                /* The five torso anchors cannot validate the other 89 joints.
                 * Recheck the complete palette before retaining a full rig. */
                ENT_CACHE validated=*old;
                validated.cham_ready=0;
                cache_cham_rig(&validated,old);
                if (validated.cham_ready) {
                    memcpy(stage[j].cham_idx,validated.cham_idx,sizeof(validated.cham_idx));
                    memcpy(stage[j].cham_native,validated.cham_native,sizeof(validated.cham_native));
                    stage[j].mesh_first=validated.mesh_first; stage[j].mesh_span=validated.mesh_span;
                    stage[j].cham_ready=1;
                }
            }
            break;
        }
    }
}

static int probe_battle_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    for (int r = 0; r < g_nregions; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != klass) continue;
                uint64_t obj = a + i;
                if (dict_looks_valid(rr_u64(obj + RR_OFF_BATTLE_MODELS))) return 1;
                uint64_t w = rr_u64(obj + RR_OFF_BATTLE_WORLD);
                if (PL(w) && dict_looks_valid(rr_u64(w + RR_OFF_WEM_BATTLE_CHARS))) return 1;
            }
        }
    }
    return 0;
}

static uint64_t resolve_battle_class(void) {
    collect_hits("BattleEntitiesModel");
    if (!g_nhits) return 0;
    collect_candidates("BattleEntitiesModel");
    for (int i = 0; i < g_ncands; i++)
        if (probe_battle_class(g_cands[i])) return g_cands[i];
    return 0;
}

static uint64_t find_battle_instance(void) {
    if (!g_k_battle) return 0;
    uint64_t best = 0;
    LONG best_n = -1;
    static uint8_t buf[0x10000];
    for (int r = 0; r < g_nregions; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (v != g_k_battle) continue;
                uint64_t b = a + i;
                uint64_t dict = rr_u64(b + RR_OFF_BATTLE_MODELS);
                if (!dict_looks_valid(dict)) continue;
                LONG n = rr_i32(dict + 0x20);
                if (n > best_n) { best_n = n; best = b; }
            }
        }
    }
    return best;
}

/* Fill from BattleEntitiesModel._models (+0x50). The map holds entity models;
 * each BattleCharacterEntityModel exposes its client-interpolated
 * SimulatedModel at +0x30, which is the copy the renderer draws and therefore
 * moves smoothly between replication ticks. Older layouts put the character
 * model in the map directly, which is still accepted.
 * Returns the entry count, or -1 when the map is not usable so the caller can
 * fall back to the world dictionary. */
static int cache_from_entities(void) {
    if (!PL(g_battle) || !g_k_char || !PL(g_world)) return -1;
    uint64_t battle_klass = rr_u64(g_battle);
    if (!battle_klass || !class_named(battle_klass, "BattleEntitiesModel")) return -1;
    uint64_t world_ref = rr_u64(g_battle + RR_OFF_BATTLE_WORLD);
    if (PL(world_ref) && world_ref != g_world) return -1;

    uint64_t dict = rr_u64(g_battle + RR_OFF_BATTLE_MODELS);
    if (!PL(dict)) return -1;
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride)) return -1;
    if (n <= 0 || n > 4096 || stride < 0x18) return -1;

    static uint8_t buf[0x10000];
    size_t bytes = (size_t)n * (size_t)stride;
    if (bytes > sizeof(buf)) bytes = sizeof(buf);
    int per = (int)(bytes / (size_t)stride);
    if (per <= 0) return -1;
    if (!rr_read(entries, buf, bytes)) return -1;

    int count = 0;
    for (int i = 0; i < per && count < RR_MAX_PLAYERS; i++) {
        uint64_t obj = 0;
        memcpy(&obj, buf + (size_t)i * (size_t)stride + 0x10, 8);
        if (!PL(obj)) continue;

        uint64_t model = 0;
        uint64_t klass = rr_u64(obj);
        if (klass == g_k_char) {
            model = obj;                       /* character model in the map */
        } else if (klass && class_named(klass, "BattleCharacterEntityModel")) {
            uint64_t sim = rr_u64(obj + RR_OFF_ENTITY_SIMULATED);
            if (PL(sim) && rr_u64(sim) == g_k_char) model = sim;
        }
        if (!model) continue;

        ENT_CACHE tmp;
        fill_entry(&tmp, model);
        if (!tmp.obj) continue;

        int dup = 0;
        for (int k = 0; k < count; ++k) if (g_stage[k].obj == tmp.obj) { dup = 1; break; }
        if (dup) continue;
        g_stage[count++] = tmp;
    }
    if (count == 0) return -1;

    cache_roster_identity(g_stage, count);
    cache_mesh_views(g_stage, count);
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)count);
    g_ncache = count;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (count) g_anchor = g_cache[0].obj;
    return count;
}

static int cache_from_world(void) {
    if (!PL(g_world) || !g_k_world) return -1;
    uint64_t klass = 0, dict = 0;
    if (!rr_read(g_world, &klass, sizeof(klass))) return -2;
    if (klass != g_k_world) return -1;
    if (!rr_read(g_world + RR_OFF_WEM_BATTLE_CHARS, &dict, sizeof(dict))) return -2;
    /* The game can tear down a world without recycling its class word. A
     * successfully read null roster is not a transient read failure. */
    if (!PL(dict)) return -1;
    uint64_t dict_class = 0;
    if (!rr_read(dict, &dict_class, sizeof(dict_class))) return -2;
    if (!PL(dict_class)) return -1;
    char dict_name[64];
    if (!u_class_name(dict_class, dict_name, sizeof(dict_name))) return -2;
    if (!strstr(dict_name, "Dictionary")) return -1;
    int used = 0;
    if (!rr_read(dict + U_DICT_COUNT, &used, sizeof(used)) || used < 0 || used > 4096) return -2;
    if (used == 0) {
        if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
        g_ncache = 0;
        if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        return 0;
    }
    int n = 0, stride = 0;
    uint64_t entries = 0;
    if (!u_dict(dict, &n, &entries, &stride)) return -2;
    if (n <= 0 || n > 4096 || stride < 0x18) return -2;

    static uint8_t buf[0x10000];
    size_t bytes = (size_t)n * (size_t)stride;
    if (bytes > sizeof(buf)) bytes = sizeof(buf);
    int per = (int)(bytes / (size_t)stride);
    if (per <= 0) return -2;
    if (!rr_read(entries, buf, bytes)) return -2;

    int count = 0;
    for (int i = 0; i < per && count < RR_MAX_PLAYERS; i++) {
        uint64_t obj = 0;
        memcpy(&obj, buf + (size_t)i * (size_t)stride + 0x10, 8);
        if (!PL(obj)) continue;
        ENT_CACHE tmp;
        fill_entry(&tmp, obj);
        if (!tmp.obj) continue;
        g_stage[count++] = tmp;
    }

    cache_roster_identity(g_stage, count);
    cache_mesh_views(g_stage, count);
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_cache, g_stage, sizeof(ENT_CACHE) * (size_t)count);
    g_ncache = count;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (count) g_anchor = g_cache[0].obj;
    return count;
}

/* Read world collections independently. Each position is validated against its
 * managed type so a stale world cannot turn arbitrary memory into a marker. */
static void cache_world_markers(void) {
    static const struct { unsigned dict_off, pos_off; int kind; const char *klass, *name; } sources[] = {
        {RR_OFF_WEM_CONTAINERS, RR_OFF_CONTAINER_POS, 3, "ContainerModel", "Container"},
        {RR_OFF_WEM_DOORS, RR_OFF_DOOR_POS, 4, "DoorModel", "Door"},
        {RR_OFF_WEM_DROPPED_LOOT, RR_OFF_DROPPED_LOOT_POS, 5, "LootModel", "Dropped loot"},
        {RR_OFF_WEM_VEHICLE_LOOT, RR_OFF_VEHICLE_LOOT_POS, 6, "VehicleLootModel", "Vehicle loot"}
    };
    LOOT_CACHE staged[RR_MAX_WORLD_MARKERS];
    float distance2[RR_MAX_WORLD_MARKERS]; RR_V3 origin = {0, 0, 0};
    int total = 0; uint64_t world = g_world;
    if (!PL(world) || rr_u64(world) != g_k_world) return;
    uint64_t camera = g_cam_obj;
    int have_origin = camera_validate(camera) && rr_read(camera + RR_OFF_CAM_POS, &origin, sizeof origin) &&
        isfinite(origin.x) && isfinite(origin.y) && isfinite(origin.z);
    for (int s = 0; s < 4; ++s) {
        BR_Config* cfg = br_get();
        int enabled = s == 0 ? cfg->show_containers : s == 1 ? cfg->show_doors : s == 2 ? cfg->show_dropped_loot : cfg->show_vehicle_loot;
        if (!enabled) continue;
        uint64_t dict = rr_u64(world + sources[s].dict_off), entries = 0;
        int n = 0, stride = 0;
        if (!u_dict(dict, &n, &entries, &stride) || n < 0 || n > 4096 || stride != 0x18) continue;
        int category_start = total;
        for (int i = 0; i < n; ++i) {
            uint8_t row[0x18]; uint64_t obj; int32_t id;
            if (!rr_read(entries + (uint64_t)i * 0x18, row, sizeof row)) break;
            memcpy(&id, row + 8, 4); memcpy(&obj, row + 0x10, 8);
            if (!u_is(obj, sources[s].klass)) continue;
            uint64_t pos = rr_u64(obj + sources[s].pos_off);
            unsigned position_offset;
            if (u_is(pos, "PositionModel")) position_offset = RR_OFF_POS_X;
            else if (u_is(pos, "InteractPositionModel")) position_offset = RR_OFF_INTERACT_POS_X;
            else continue;
            RR_V3 v;
            if (!rr_read(pos + position_offset, &v, sizeof v) || !isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z) ||
                fabsf(v.x) > 500000 || fabsf(v.y) > 500000 || fabsf(v.z) > 500000) continue;
            float dx = v.x - origin.x, dy = v.y - origin.y, dz = v.z - origin.z;
            float score = dx * dx + dy * dy + dz * dz;
            int at = rr_world_marker_reserve(distance2, category_start, &total,
                                             RR_MAX_WORLD_MARKERS / 4, score, have_origin);
            if (at < 0) continue;
            LOOT_CACHE* m = &staged[at]; memset(m, 0, sizeof *m);
            m->id = id; m->kind = sources[s].kind; m->pos = v; m->obj = obj;
            snprintf(m->name, sizeof m->name, "%s", sources[s].name);
            if (sources[s].kind == 4) {
                uint64_t state = rr_u64(obj + RR_OFF_DOOR_STATE);
                uint64_t data = u_is(state, "DoorStateModel") ? rr_u64(state + RR_OFF_DOOR_STATE_DATA) : 0;
                uint64_t value = u_is(data, "ReferenceData`1") ? rr_u64(data + RR_OFF_PRIM_VALUE) : 0;
                char name[24] = {0};
                if (u_is(value, "DoorStateDescription") && u_string(rr_u64(value + 0x10), name, sizeof name))
                    snprintf(m->name, sizeof m->name, "Door: %s", name);
            }
        }
    }
    if (world != g_world || rr_u64(world) != g_k_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_world_markers, staged, sizeof(staged[0]) * (size_t)total);
    g_nworld_markers = total; g_markers_world = world; g_markers_stamp = GetTickCount();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* Read the additional loot sources independently and publish one complete cache.
 * Concrete runtime class names are required: interface names cannot match u_is(). */
static void cache_loot_entities(void) {
    static const struct { unsigned dict_off, pos_off; int kind; const char *klass, *name; } sources[] = {
        { RR_OFF_WEM_RANDOM_LOOT, RR_OFF_RANDOM_LOOT_POS, 1, "RandomLootObjectModel", "RandomLoot" },
        { RR_OFF_WEM_CASH_LOOT, RR_OFF_CASH_LOOT_POS, 2, "CashLootNodeModel", "CashNode" },
        { RR_OFF_WEM_LOOTS, RR_OFF_DROPPED_LOOT_POS, 5, "LootModel", "Loot" },
        { RR_OFF_WEM_VEHICLE_LOOT, RR_OFF_VEHICLE_LOOT_POS, 6, "VehicleLootModel", "VehicleLoot" }
    };
    LOOT_ENT_CACHE staged[RR_MAX_LOOT_ENTS];
    static uint8_t buf[0x10000]; /* scan_worker is the only caller */
    uint64_t world = g_world;
    BR_Config* cfg = br_get();
    int total = 0;
    if (!PL(world) || rr_u64(world) != g_k_world || (!cfg->show_loot && !cfg->show_loot_nodes)) return;

    for (int source = 0; source < 4 && total < RR_MAX_LOOT_ENTS; ++source) {
        if (source == 1 ? !cfg->show_loot_nodes : !cfg->show_loot) continue;
        uint64_t dict = rr_u64(world + sources[source].dict_off), entries = 0;
        int n = 0, stride = 0;
        if (!u_dict(dict, &n, &entries, &stride) || n <= 0 || n > 4096 || stride != 0x18) continue;
        /* Read whole rows, respecting rr_read's 64 KiB request limit. */
        int per = n < (int)(sizeof(buf) / 0x18) ? n : (int)(sizeof(buf) / 0x18);
        if (!rr_read(entries, buf, (size_t)per * 0x18)) continue;
        for (int i = 0; i < per && total < RR_MAX_LOOT_ENTS; ++i) {
            uint8_t* row = buf + (size_t)i * 0x18;
            uint64_t obj = 0, desc = 0;
            int32_t hash, id;
            memcpy(&hash, row, 4); memcpy(&id, row + 8, 4); memcpy(&obj, row + 0x10, 8);
            if (hash < 0 || !PL(obj) || !u_is(obj, sources[source].klass)) continue;
            RR_V3 pos;
            uint64_t pos_addr = 0;
            if (source == 0) {
                /* The Vector3 belongs to the description, not the model. */
                uint8_t taken = 255;
                uint64_t state = rr_u64(obj + 0x10);
                desc = rr_u64(obj + 0x20);
                if (!u_is(state, "BoolData") || !rr_read(state + RR_OFF_PRIM_VALUE, &taken, 1) || taken ||
                    !u_is(desc, "RandomLootObjectDescription") || rr_i32(desc + 0x20) != id) continue;
                pos_addr = desc + sources[source].pos_off;
                if (!rr_read(pos_addr, &pos, sizeof(pos))) continue;
            } else if (source >= 2) {
                uint64_t position = rr_u64(obj + sources[source].pos_off);
                unsigned offset;
                if (u_is(position, "PositionModel")) offset = RR_OFF_POS_X;
                else if (u_is(position, "InteractPositionModel")) offset = RR_OFF_INTERACT_POS_X;
                else continue;
                pos_addr = position + offset;
                if (!rr_read(pos_addr, &pos, sizeof(pos))) continue;
                /* LootModel and VehicleLootModel carry <Id> (int) at +0x10,
                 * not a description pointer. Leave desc zero so the entry keeps
                 * the generic source name instead of dereferencing a value made
                 * of an id and the adjacent pointer's low half. */
            } else {
                /* CashLootNodeModel: _cashAmountData (pointer) at +0x10, then
                 * <Description> at +0x18. The description owns EntityId
                 * (+0x20) and Position (+0x24); the node itself has no
                 * Vector3, so +0x10 must never be used as one. */
                desc = rr_u64(obj + RR_OFF_CASH_LOOT_DESC);
                if (!u_is(desc, "LocationCashLootNodeDescription") ||
                    rr_i32(desc + RR_OFF_CASH_LOOT_ENTITY_ID) != id) continue;
                pos_addr = desc + sources[source].pos_off;
                if (!rr_read(pos_addr, &pos, sizeof(pos))) continue;
            }
            if (!isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z) ||
                fabsf(pos.x) > 500000 || fabsf(pos.y) > 500000 || fabsf(pos.z) > 500000) continue;
            LOOT_ENT_CACHE* entry = &staged[total++];
            memset(entry, 0, sizeof(*entry));
            entry->pos = pos; entry->kind = sources[source].kind; entry->obj = obj; entry->id = id;
            entry->pos_addr = pos_addr; entry->desc = desc;
            if (PL(desc)) u_string(rr_u64(desc + RR_OFF_DESC_NAME), entry->name, sizeof(entry->name));
            if (!entry->name[0]) snprintf(entry->name, sizeof(entry->name), "%s", sources[source].name);
        }
    }
    if (world != g_world || rr_u64(world) != g_k_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_loot_ents, staged, sizeof(staged[0]) * (size_t)total);
    g_nloot_ents = total; g_loot_ents_world = world; g_loot_ents_stamp = GetTickCount();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* World membership defines hiding-object coverage. Cosmetic type delegates
 * and compiler-generated closure names must not exclude boxes or toilets. */
static void cache_hide_objects(void) {
    uint64_t world = g_world;
    static RR_HIDE_SNAPSHOT staged;
    if (!PL(world) || rr_u64(world) != g_k_world) return;
    if(!rr_hide_read(g_battle_model,world,&staged))memset(&staged,0,sizeof(staged));
    if (world != g_world || rr_u64(world) != g_k_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    g_hide_snapshot=staged;
    memcpy(g_hide_objects,staged.objects,sizeof(staged.objects[0])*(size_t)staged.nobjects);
    g_nhide_objects=staged.nobjects;g_hide_world=world;g_hide_stamp=GetTickCount();
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

static uint64_t loot_delegate_value(uint64_t func, int direct_offset, const char* closure) {
    if (!u_is(func,"Func`1")) return 0;
    uint64_t target=rr_u64(func+0x20);
    if (closure && u_is(target,closure)) return rr_u64(target+(uint64_t)direct_offset);
    if (!u_is(target,"<>c__DisplayClass5_0`1")) return 0;
    uint64_t en=rr_u64(target+0x10); int index=rr_i32(target+0x18);
    if (!u_is(en,"Enum`1")) return 0;
    uint64_t list=rr_u64(en+0x10);
    if (!u_is(list,"List`1")) return 0;
    int count=rr_i32(list+0x18); uint64_t array=rr_u64(list+0x10);
    if (!PL(array) || count<0 || count>100000 || index<0 || index>=count ||
        rr_u64(array+0x18)<(uint64_t)count) return 0;
    return rr_u64(array+0x20+(uint64_t)index*8);
}

/* Runs on the discovery worker. A slot is published only after its world,
 * state, description, position and item have all been validated. */
/* Track rejection reasons per loot kind. An invalid chain must remain
 * distinguishable from a successfully read empty/taken flag.
 */
enum {
    LST_SEEN = 0,   /* dictionary entries                                  */
    LST_CLASS,      /* obj is not the expected node class                  */
    LST_DESC,       /* description class wrong, or its key does not match  */
    LST_POS,        /* position unreadable or not finite                   */
    LST_EMPTY,      /* node is already empty/taken - the normal skip        */
    LST_FLAG,       /* the empty/taken flag itself is unreadable            */
    LST_LOOT,       /* loot description class wrong                        */
    LST_INV,        /* item description class wrong                        */
    LST_RARITY,     /* rarity outside 1..6                                 */
    LST_NAME,       /* item name unreadable                                */
    LST_N
};
static int g_loot_stat[2][LST_N];

/* Resolve only straight-line int-returning price delegates. This reads values;
 * it never invokes callbacks, executes target code or writes to the game.
 * Complex callbacks remain unavailable rather than guessing a sale formula. */
static int loot_delegate_price(uint64_t function, int* out) {
    if(!out || !u_is(function,"Func`1") || !PL(g_module))return 0;
    uint64_t method=rr_u64(function+0x10), target=rr_u64(function+0x20);
    for(int hop=0;hop<4;++hop) {
        if(method<g_module || method-g_module>RR_PRICING_IMAGE_SIZE-16)return 0;
        uint8_t code[16];if(!rr_read(method,code,sizeof(code)))return 0;
        if(code[0]==0xE9) {int32_t relative;memcpy(&relative,code+1,4);method+=5+(int64_t)relative;continue;}
        if(code[0]==0xEB) {method+=2+(int8_t)code[1];continue;}
        const uint8_t* instruction=code;
        if(!memcmp(code,"\xF3\x0F\x1E\xFA",4))instruction+=4;
        int32_t value;
        if(instruction[0]==0xB8 && instruction[5]==0xC3)memcpy(&value,instruction+1,4);
        else if((instruction[0]==0x33 || instruction[0]==0x31) && instruction[1]==0xC0 && instruction[2]==0xC3)value=0;
        else {
            int32_t offset=-1;
            if(instruction[0]==0x8B && instruction[1]==0x41 && instruction[3]==0xC3)offset=(int8_t)instruction[2];
            else if(instruction[0]==0x8B && instruction[1]==0x81 && instruction[6]==0xC3)memcpy(&offset,instruction+2,4);
            if(offset<0x10 || offset>0x1000 || !PL(target) || !PL(rr_u64(target)) ||
               !rr_read(target+(uint64_t)offset,&value,sizeof(value)))return 0;
        }
        if(value<0)return 0;
        *out=value;return 1;
    }
    return 0;
}
static void loot_read_prices(uint64_t inventory, int* base, int* npc, unsigned* flags) {
    *base=*npc=0;*flags=0;
    if(!u_is(inventory,"InventoryItemDescription"))return;
    if(loot_delegate_price(rr_u64(inventory+RR_OFF_ITEM_BASE_PRICE_FUNC),base))*flags|=RR_LOOT_PRICE_BASE;
    uint8_t can_sell=0;
    if(rr_read(inventory+RR_OFF_ITEM_CAN_SELL,&can_sell,1) && can_sell==1 &&
       loot_delegate_price(rr_u64(inventory+RR_OFF_ITEM_SELL_PRICE_FUNC),npc))*flags|=RR_LOOT_PRICE_NPC;
}

static void cache_loot(int kind) {
    uint64_t world=g_world;
    int st[LST_N];
    if (!PL(world) || rr_u64(world)!=g_k_world) return;
    LOOT_CACHE staged[RR_MAX_LOOT];
    int total=0;
    uint64_t dict=rr_u64(world+(kind==1?0xA0:0xB0)), entries=0;
    int used=0,n=0,stride=0;
    memset(st,0,sizeof st);
    if (!rr_ok() || (dict && (!PL(dict) || !rr_read(dict+U_DICT_COUNT,&used,4) || used<0 || used>4096))) return;
    if (used && (!u_dict(dict,&n,&entries,&stride) || n!=used || stride!=0x18)) return;
    for (int i=0;i<n && total<RR_MAX_LOOT;++i) {
        uint8_t entry[0x18]; int32_t key; uint64_t obj;
        if (!rr_read(entries+(uint64_t)i*0x18,entry,sizeof(entry))) break;
        st[LST_SEEN]++;
        memcpy(&key,entry+8,4); memcpy(&obj,entry+0x10,8);
        if (!u_is(obj,kind==1?"RandomLootObjectModel":"LootNodeModel")) { st[LST_CLASS]++; continue; }
        uint64_t desc=rr_u64(obj+(kind==1?0x20:0x10)), inventory=0, lootobj=0;
        if (!u_is(desc,kind==1?"RandomLootObjectDescription":"LocationLootNodeDescription") ||
            rr_i32(desc+0x20)!=key) { st[LST_DESC]++; continue; }
        RR_V3 pos;
        uint64_t pos_addr = desc + (kind==1?0x24:0x38);
        if (!rr_read(pos_addr,&pos,sizeof(pos)) ||
            !isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z) ||
            fabsf(pos.x)>500000 || fabsf(pos.y)>500000 || fabsf(pos.z)>500000) { st[LST_POS]++; continue; }
        uint64_t flag_addr = 0;
        if (kind==1) {
            uint64_t state=rr_u64(obj+0x10),ref=rr_u64(obj+0x18); uint8_t taken=255;
            if (!u_is(state,"BoolData") || !rr_read(state+0x18,&taken,1)) { st[LST_FLAG]++; continue; }
            if (taken!=0) { st[LST_EMPTY]++; continue; }
            if (!u_is(ref,"ReferenceData`1")) { st[LST_FLAG]++; continue; }
            flag_addr = state + 0x18;
            uint64_t item=rr_u64(ref+0x18);
            if (!u_is(item,"LootObjectItemDescription")) { st[LST_LOOT]++; continue; }
            lootobj=item;
            inventory=loot_delegate_value(rr_u64(item+0x20),0,NULL);
        } else {
            uint64_t emptyflag=rr_u64(obj+0x30),data=PL(emptyflag)?rr_u64(emptyflag+0x10):0;
            uint8_t value=255;
            if (!u_is(emptyflag,"PrimitiveModel`1") || !u_is(data,"BoolData") ||
                !rr_read(data+0x18,&value,1)) { st[LST_FLAG]++; continue; }
            if (value!=0) { st[LST_EMPTY]++; continue; }
            flag_addr = data + 0x18;
            uint64_t loot=loot_delegate_value(rr_u64(desc+0x30),0x18,"<>c__DisplayClass46_0");
            if (!u_is(loot,"LootNodeLootDescription")) { st[LST_LOOT]++; continue; }
            lootobj=loot;
            inventory=loot_delegate_value(rr_u64(loot+0x30),0x10,"<>c__DisplayClass3_0");
        }
        if (!u_is(inventory,"InventoryItemDescription")) { st[LST_INV]++; continue; }
        int rarity=rr_i32(inventory+0x30);
        if (!rr_ok() || rarity<0 || rarity>6) { st[LST_RARITY]++; continue; }
        LOOT_CACHE *l=&staged[total]; memset(l,0,sizeof(*l));
        if (!u_string(rr_u64(inventory+0x10),l->name,sizeof(l->name))) { st[LST_NAME]++; continue; }
        l->id=key; l->kind=kind; l->rarity=rarity; l->pos=pos;
        l->obj=obj; l->pos_addr=pos_addr; l->flag_addr=flag_addr;
        l->desc=desc; l->loot=lootobj; l->inv=inventory;
        if(br_get()->show_loot_price)loot_read_prices(inventory,&l->base_price,&l->sell_price,&l->price_flags);
        ++total;
    }
    if (world!=g_world || rr_u64(world)!=g_k_world) return;
    int slot=kind-1;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_loot[slot],staged,sizeof(LOOT_CACHE)*(size_t)total);
    g_nloot[slot]=total; g_loot_world[slot]=world; g_loot_stamp[slot]=GetTickCount();
    memcpy(g_loot_stat[slot],st,sizeof st);
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* Loot vacuum. */

/* Writes to loot state, from the addresses cache_loot already validated.
 *
 *   mode 0 "move"  - write the local player's position over each loot
 *                    position, so proximity pickup sees the item there
 *   mode 1 "taken" - set the taken (loose loot) / empty (node) flag
 *
 * apply == 0 resolves and counts only: that is how to see what would be
 * touched before anything changes.
 *
 * Every entry is re-validated immediately before its write - the model still
 * has the expected class name, and its flag is still 0 - so a cache entry that
 * aged out is skipped instead of writing through a stale address. Writes are
 * capped per call for the same reason.
 *
 * Not re-entrant: one caller at a time (the diagnostic mode or the overlay's
 * worker), which is why the staging buffer below can be static.
 */
int rr_loot_vacuum(int mode, int apply, RR_V3* local_pos_out,
                   int* out_ok, int* out_skipped) {
    static LOOT_CACHE items[RR_MAX_LOOT];
    RR_V3 local_pos;
    uint64_t world = g_world;
    unsigned scene = g_scene_generation;
    DWORD now = GetTickCount();
    int have_local = 0, ok = 0, skipped = 0;
    enum { MAX_WRITES = 64 };

    if (out_ok) *out_ok = 0;
    if (out_skipped) *out_skipped = 0;
    memset(&local_pos, 0, sizeof(local_pos));
    if (local_pos_out) memset(local_pos_out, 0, sizeof(*local_pos_out));
    if (!g_cs_ready || !PL(world) || rr_u64(world) != g_k_world) return 0;

    /* The local player's transform is the destination for mode 0. */
    for (int i = 0; i < g_ncache; ++i) {
        RR_V3 p;

        if (world != g_world || scene != g_scene_generation) break;
        if (!g_cache[i].local || !PL(g_cache[i].tr)) continue;
        if (!rr_read(g_cache[i].tr + RR_OFF_CTM_X, &p, sizeof(p))) continue;
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) continue;
        local_pos = p;
        have_local = 1;
        break;
    }
    if (local_pos_out && have_local) memcpy(local_pos_out, &local_pos, sizeof(local_pos));
    if (mode == 0 && !have_local) return 0;

    for (int kind = 0; kind < 2; ++kind) {
        const char* want = kind == 1 ? "RandomLootObjectModel" : "LootNodeModel";
        int n = 0;

        /* Copy under the lock; the writes below are IOCTLs and must not hold it.
         * Only a cache published for this world and still inside the same five
         * second window the renderer trusts may be used. */
        EnterCriticalSection(&g_cache_cs);
        if (g_loot_world[kind] == world && (DWORD)(now - g_loot_stamp[kind]) < 5000) {
            n = g_nloot[kind];
            if (n > RR_MAX_LOOT) n = RR_MAX_LOOT;
            memcpy(items, g_loot[kind], sizeof(LOOT_CACHE) * (size_t)n);
        }
        LeaveCriticalSection(&g_cache_cs);

        for (int i = 0; i < n; ++i) {
            const LOOT_CACHE* e = &items[i];
            uint8_t flag = 1;
            uint64_t desc;

            if (world != g_world || scene != g_scene_generation ||
                !PL(e->obj) || !PL(e->flag_addr) ||
                !u_is(e->obj, want)) { skipped++; continue; }
            /* Re-check the description link the cache was built from: a scene
             * change or a recycled heap block can leave the class name intact
             * while the stored addresses now belong to another object. */
            desc = rr_u64(e->obj + (kind == 1 ? 0x20 : 0x10));
            if (!PL(e->desc) || desc != e->desc || !PL(e->pos_addr) ||
                rr_i32(e->desc + 0x20) != e->id ||
                e->pos_addr != e->desc + (kind == 1 ? RR_OFF_RANDOM_LOOT_POS : RR_OFF_LOOT_POS) ||
                !u_is(e->desc, kind == 1 ? "RandomLootObjectDescription"
                                         : "LocationLootNodeDescription")) {
                skipped++; continue;
            }
            if (!rr_read(e->flag_addr, &flag, 1) || flag != 0) { skipped++; continue; }

            if (!apply) { ok++; continue; }
            if (ok >= MAX_WRITES) { skipped++; continue; }

            if (mode == 1) {
                uint8_t one = 1;
                if (rr_write(e->flag_addr, &one, 1)) ok++; else skipped++;
            } else {
                if (rr_write(e->pos_addr, &local_pos, sizeof(local_pos))) ok++; else skipped++;
            }
        }
    }

    if (out_ok) *out_ok = ok;
    if (out_skipped) *out_skipped = skipped;
    return ok + skipped;
}

/* Auto-loot driver: bring nearby loot into reach.
 *
 * Every published cache is walked in one pass - loot nodes, loose loot, cash
 * nodes, dropped loot from bodies and vehicle loot. An entry within max_cm of
 * the local player has the player's own Vector3 written over its position
 * (mode 0), which is the state the client's proximity pickup reads: the object
 * is now at arm's length and the game issues its own take command. Mode 1 sets
 * the taken / empty flag on the node caches that carry one.
 *
 * Nothing is invented: no item, no message, no server call. The write changes
 * only the client copy of where a cached object sits.
 *
 * Entries are re-validated by class immediately before the write, writes are
 * capped per call so a frame is never held long, and one object is retried no
 * sooner than AUTO_RETRY_MS so an item the client has not consumed yet is not
 * rewritten every tick. apply 0 resolves and counts without writing.
 */
int rr_loot_auto(int mode, int apply, int max_cm, int* out_ok, int* out_skipped) {
    typedef struct {
        uint64_t obj, pos_addr, flag_addr, desc;
        RR_V3 pos;
        int32_t id;
        int cls;
    } AUTO_ENT;
    enum { MAX_WRITES = 12, AUTO_RETRY_MS = 2000, RECENT = 96 };
    static AUTO_ENT list[RR_MAX_LOOT * 2 + RR_MAX_LOOT_ENTS];
    static uint64_t recent_obj[RECENT];
    static DWORD recent_at[RECENT];
    static unsigned recent_scene;
    static int recent_pos;
    RR_V3 local_pos;
    uint64_t world = g_world;
    unsigned scene = g_scene_generation;
    DWORD started = GetTickCount();
    float maxm, max2;
    int have_local = 0, ok = 0, skipped = 0, n = 0, i;

    if (out_ok) *out_ok = 0;
    if (out_skipped) *out_skipped = 0;
    if (!g_cs_ready || !PL(world) || rr_u64(world) != g_k_world) return 0;
    if (max_cm <= 0) max_cm = 1200;
    maxm = (float)max_cm / 100.0f;
    max2 = maxm * maxm;

    /* A recycled object address must not inherit the retry window of the
     * previous scene, or freshly spawned loot stays skipped for two seconds. */
    if (scene != recent_scene) {
        recent_scene = scene;
        memset(recent_obj, 0, sizeof(recent_obj));
        memset(recent_at, 0, sizeof(recent_at));
        recent_pos = 0;
    }

    for (i = 0; i < g_ncache; ++i) {
        RR_V3 p;
        if (world != g_world || scene != g_scene_generation) return 0;
        if (!g_cache[i].local || !PL(g_cache[i].tr)) continue;
        if (!rr_read(g_cache[i].tr + RR_OFF_CTM_X, &p, sizeof p)) continue;
        if (!isfinite(p.x) || !isfinite(p.y) || !isfinite(p.z)) continue;
        local_pos = p;
        have_local = 1;
        break;
    }
    if (mode == 0 && !have_local) return 0;

    /* Copy the caches under the lock; every write below is an IOCTL and must
     * not hold it. Slot 0 is LootNodeModel, slot 1 RandomLootObjectModel.
     * A cache is only eligible when it was published for this world and is
     * still inside the five second window the renderer trusts. */
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int slot = 0; slot < 2; ++slot) {
        int cnt;
        if (g_loot_world[slot] != world || (DWORD)(started - g_loot_stamp[slot]) >= 5000) continue;
        cnt = g_nloot[slot];
        if (cnt > RR_MAX_LOOT) cnt = RR_MAX_LOOT;
        for (i = 0; i < cnt; ++i) {
            const LOOT_CACHE* e = &g_loot[slot][i];
            list[n].obj = e->obj; list[n].pos_addr = e->pos_addr; list[n].flag_addr = e->flag_addr;
            list[n].desc = e->desc; list[n].id = e->id;
            list[n].pos = e->pos; list[n].cls = slot; ++n;
        }
    }
    if (g_loot_ents_world == world && (DWORD)(started - g_loot_ents_stamp) < 5000) {
        int cnt = g_nloot_ents;
        if (cnt > RR_MAX_LOOT_ENTS) cnt = RR_MAX_LOOT_ENTS;
        for (i = 0; i < cnt; ++i) {
            const LOOT_ENT_CACHE* e = &g_loot_ents[i];
            list[n].obj = e->obj; list[n].pos_addr = e->pos_addr; list[n].flag_addr = 0;
            list[n].desc = e->desc; list[n].id = e->id;
            list[n].pos = e->pos; list[n].cls = e->kind; ++n;
        }
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);

    for (i = 0; i < n && ok < MAX_WRITES; ++i) {
        const AUTO_ENT* e = &list[i];
        const char* want;
        float dx, dy, dz;
        DWORD now = GetTickCount();
        int slot = -1;
        RR_V3 live;

        if (world != g_world || scene != g_scene_generation) break;
        if (!PL(e->obj) || !PL(e->pos_addr)) { ++skipped; continue; }
        dx = e->pos.x - local_pos.x; dy = e->pos.y - local_pos.y; dz = e->pos.z - local_pos.z;
        if (dx * dx + dy * dy + dz * dz > max2) continue;
        switch (e->cls) {
        case 0: want = "LootNodeModel"; break;
        case 1: want = "RandomLootObjectModel"; break;
        case 2: want = "CashLootNodeModel"; break;
        case 5: want = "LootModel"; break;
        case 6: want = "VehicleLootModel"; break;
        default: ++skipped; continue;
        }
        if (!u_is(e->obj, want)) { ++skipped; continue; }

        /* Re-check the whole chain, not just the class name. A scene change
         * can recycle an object address, and writing a Vector3 into +0x10 of a
         * cash node (its _cashAmountData pointer) used to corrupt the node. */
        if (e->cls == 0 || e->cls == 1) {
            uint64_t desc = rr_u64(e->obj + (e->cls == 1 ? 0x20 : 0x10));
            if (!PL(e->desc) || desc != e->desc || rr_i32(e->desc + 0x20) != e->id ||
                e->pos_addr != e->desc + (e->cls == 1 ? RR_OFF_RANDOM_LOOT_POS : RR_OFF_LOOT_POS) ||
                !u_is(e->desc, e->cls == 1 ? "RandomLootObjectDescription"
                                           : "LocationLootNodeDescription")) {
                ++skipped; continue;
            }
        } else if (e->cls == 2) {
            uint64_t desc = rr_u64(e->obj + RR_OFF_CASH_LOOT_DESC);
            if (!PL(e->desc) || desc != e->desc ||
                !u_is(e->desc, "LocationCashLootNodeDescription") ||
                rr_i32(e->desc + RR_OFF_CASH_LOOT_ENTITY_ID) != e->id ||
                e->pos_addr != e->desc + RR_OFF_CASH_LOOT_POS) {
                ++skipped; continue;
            }
        } else {
            /* Dropped/vehicle loot: the position is a PositionModel pointer.
             * These models carry an integer id at +0x10 and no description
             * link, so only the position chain is revalidated. */
            uint64_t position = rr_u64(e->obj + (e->cls == 6 ? RR_OFF_VEHICLE_LOOT_POS
                                                              : RR_OFF_DROPPED_LOOT_POS));
            unsigned off = 0;
            if (!PL(position)) { ++skipped; continue; }
            if (u_is(position, "PositionModel")) off = RR_OFF_POS_X;
            else if (u_is(position, "InteractPositionModel")) off = RR_OFF_INTERACT_POS_X;
            if (!off || e->pos_addr != position + off) { ++skipped; continue; }
        }
        /* The cached coordinates must still describe this address. Loot is
         * static, so anything far from the sample is a different object. */
        if (!rr_read(e->pos_addr, &live, sizeof live) ||
            !isfinite(live.x) || !isfinite(live.y) || !isfinite(live.z)) { ++skipped; continue; }
        dx = live.x - e->pos.x; dy = live.y - e->pos.y; dz = live.z - e->pos.z;
        if (dx * dx + dy * dy + dz * dz > 2500.0f) { ++skipped; continue; }

        for (int r = 0; r < RECENT; ++r) if (recent_obj[r] == e->obj) { slot = r; break; }
        if (slot >= 0) {
            if (now - recent_at[slot] < AUTO_RETRY_MS) { ++skipped; continue; }
            recent_at[slot] = now;
        } else {
            recent_obj[recent_pos] = e->obj;
            recent_at[recent_pos] = now;
            recent_pos = (recent_pos + 1) % RECENT;
        }

        if (!apply) { ++ok; continue; }
        if (mode == 1 && PL(e->flag_addr)) {
            uint8_t flag = 1, one = 1;
            if (!rr_read(e->flag_addr, &flag, 1) || flag != 0) { ++skipped; continue; }
            if (rr_write(e->flag_addr, &one, 1)) ++ok; else ++skipped;
        } else if (rr_write(e->pos_addr, &local_pos, sizeof local_pos)) {
            ++ok;
        } else {
            ++skipped;
        }
    }

    if (out_ok) *out_ok = ok;
    if (out_skipped) *out_skipped = skipped;
    return n;
}

/* ---- insta loot ----------------------------------------------------------
 * The loot window reveals its cells one at a time. RevealContainerModel.Slot
 * names the cell that is animating, and every InventoryCellsRevealSlotUpdater
 * runs a small state machine: 0 scan, 1 wait for the scan border, 2 shine,
 * 3 done. Slot only advances from the cell whose _slotIndex equals it, in the
 * state-3 handler (IncrementSlot + ResetViewContent), so writing 3 into that
 * one cell's _state each frame makes the game run its own completion path at
 * frame rate. The animation is skipped but the content is torn down through
 * ResetViewContent exactly like a finished reveal, which is the state every
 * cell ends in anyway once the pointer has walked the grid.
 *
 * Cells are deliberately not forced all at once: RevealingCount is the number
 * of live contents (CreateView +1, ResetViewContent -1) and tearing them down
 * out of order would drive it to zero while Slot is still at the start.
 *
 * The slot list lives on InventoryCellsRevealUpdater, which the dialog keeps
 * private. It is reached through the published updater graph (Game ->
 * ScreenManager -> battle screen -> dialog updater), so the first container in
 * a raid is fast-forwarded on the frame it appears. A budgeted heap sweep
 * remains as a fallback for a build where that chain changes.
 */
#define RR_OFF_INV_DIALOG_MODEL  0x178u  /* BattleModel.InventoryDialogModel */
#define RR_OFF_INV_CURRENT_MODEL 0x18u   /* InventoryDialogModel.CurrentInventoryModel */
#define RR_OFF_INV_REVEAL_MODEL  0x18u   /* CurrentInventoryModel.RevealContainerModel */
#define RR_OFF_REVEAL_SLOT       0x18u   /* RevealContainerModel.Slot (i32) */
#define RR_OFF_REVEAL_COUNT      0x1Cu   /* RevealContainerModel.RevealingCount (i32) */
#define RR_OFF_REVEAL_UPDATERS   0x20u   /* InventoryCellsRevealUpdater._updaters */
#define RR_OFF_REVEAL_MODEL_REF  0x28u   /* InventoryCellsRevealUpdater._revealContainerModel */
#define RR_OFF_SLOT_MODEL        0x20u   /* slot._model */
#define RR_OFF_SLOT_INDEX        0x58u   /* slot._slotIndex */
#define RR_OFF_SLOT_CONTENT      0x70u   /* slot._content */
#define RR_OFF_SLOT_STATE        0x80u   /* slot._state */
#define RR_OFF_LIST_ITEMS        0x10u   /* List<T>._items */
#define RR_OFF_LIST_SIZE         0x18u   /* List<T>._size */

/* Object-graph route to the private reveal updater. These are declaration
 * offsets from the harvested type tables, so they do not depend on the heap
 * layout: the root Game publishes ScreenManager, ScreenManager publishes the
 * battle screen updater, and the dialog composite publishes the reveal
 * updater. A handful of pointer reads replaces the multi-gigabyte sweep. */
#define RR_OFF_SCREENMGR_UPDATER 0x50u   /* ScreenManager._currentUpdater */
#define RR_OFF_BATTLE_SCREEN_UPD 0x18u   /* BattleScreenUpdater._updater */
#define RR_OFF_INV_DLG_UPDATERS  0x20u   /* InventoryDialogUpdater._updaters */
#define RR_OFF_SCREENS_DISPOSE   0x20u   /* ScreensUpdater._disposeModels */
#define RR_OFF_DICT_STRIDE       0x20u   /* Dictionary<IScreenModel, (IUpdater, IDisposable)> entry */

#define INSTA_SCAN_CHUNK  0x10000u
#define INSTA_SCAN_BUDGET 0x400000u      /* 4 MB per frame while discovering */
#define INSTA_RETRY_MS    1000u
#define INSTA_GRACE       20             /* frames before a fresh model is swept */
#define INSTA_GRAPH_NODES 512
#define INSTA_GRAPH_CANDS 16
#define INSTA_GRAPH_DEPTH 8
#define INSTA_GRAPH_IDLE_MS 250u

static uint64_t g_insta_world;           /* world the insta state belongs to */
static uint64_t g_insta_model;           /* model the tick last saw */
static uint64_t g_insta_owner;           /* InventoryCellsRevealUpdater */
static uint64_t g_insta_scan_model;      /* sweep cursor owner */
static int      g_insta_scan_region;
static uint64_t g_insta_scan_off;
static DWORD    g_insta_next_try;
static int      g_insta_logged;
static int      g_insta_wrote;
static int      g_insta_miss;            /* frames without a matching cell */
static int      g_insta_sweep_done;      /* a full sweep just finished empty */
static DWORD    g_insta_diag_at;         /* rate limiter for the gate report */
static int      g_insta_diag_gate = -1;
static uint64_t g_insta_sweep_log_model;
static uint64_t g_insta_game_model;      /* model whose Game list was dumped */
static uint64_t g_insta_cand[INSTA_GRAPH_CANDS]; /* every live reveal updater */
static int      g_insta_ncand;
static DWORD    g_insta_graph_at;        /* last object-graph walk */
static int      g_insta_graph_dumped;    /* the graph was reported once */
static uint64_t g_insta_dummy_model;     /* idle dummy model already reported */

static void insta_reset(void) {
    g_insta_world = 0;
    g_insta_model = 0;
    g_insta_owner = 0;
    g_insta_scan_model = 0;
    g_insta_scan_region = 0;
    g_insta_scan_off = 0;
    g_insta_next_try = 0;
    g_insta_logged = 0;
    g_insta_wrote = 0;
    g_insta_miss = 0;
    g_insta_sweep_done = 0;
    g_insta_diag_at = 0;
    g_insta_diag_gate = -1;
    g_insta_sweep_log_model = 0;
    g_insta_game_model = 0;
    g_insta_ncand = 0;
    g_insta_graph_at = 0;
    g_insta_graph_dumped = 0;
    g_insta_dummy_model = 0;
}

/* A container that does nothing has to leave evidence behind: every early
 * return reports once a second, and a changed gate reports at once. The file
 * is discovery.log beside the game, the same one the sweep already writes. */
static int insta_diag(int gate) {
    const DWORD now = GetTickCount();
    if (gate == g_insta_diag_gate && (DWORD)(now - g_insta_diag_at) < 1000) return 0;
    g_insta_diag_gate = gate;
    g_insta_diag_at = now;
    return 1;
}

/* Class name of `obj`, or "?" when the pointer does not lead to a class. The
 * caller must use one buffer per dlog call: the result is static. */
static const char* insta_name(uint64_t obj, char* buf, int cap) {
    buf[0] = 0;
    if (PL(obj)) u_class_name(rr_u64(obj), buf, cap);
    if (!buf[0] && cap > 1) { buf[0] = '?'; buf[1] = 0; }
    return buf;
}

/* Parent chain for the gate reports: a nested subclass such as
 * CurrentInventoryModel+Loot prints as "Loot<CurrentInventoryModel<Object". */
static const char* insta_chain(uint64_t obj, char* buf, int cap) {
    int at = 0, depth = 0;
    uint64_t k = PL(obj) ? rr_u64(obj) : 0;
    if (cap <= 0) return buf;
    buf[0] = 0;
    while (PL(k) && depth < 4 && at < cap - 1) {
        char nm[96];
        int i = 0;
        if (!u_class_name(k, nm, sizeof nm)) break;
        if (depth && at < cap - 1) buf[at++] = '<';
        while (nm[i] && at < cap - 1) buf[at++] = nm[i++];
        buf[at] = 0;
        k = rr_u64(k + U_CLASS_PARENT);
        ++depth;
    }
    if (!buf[0] && cap > 1) { buf[0] = '?'; buf[1] = 0; }
    return buf;
}

/* The parent updater outlives the container and is re-initialised for the
 * next one, so a candidate is only good when its list actually holds a cell
 * built for this RevealContainerModel. Without that check a stale updater
 * with a populated list could be cached forever. */
static int insta_list_has_model(uint64_t owner, uint64_t model) {
    uint64_t list = rr_u64(owner + RR_OFF_REVEAL_UPDATERS);
    uint64_t items;
    int n, i;
    if (!PL(list)) return 0;
    items = rr_u64(list + RR_OFF_LIST_ITEMS);
    n = rr_i32(list + RR_OFF_LIST_SIZE);
    if (!PL(items) || n <= 0 || n > 512) return 0;
    for (i = 0; i < n; ++i) {
        const uint64_t slot = rr_u64(items + U_ARR_DATA + (uint64_t)i * 8);
        if (PL(slot) && rr_u64(slot + RR_OFF_SLOT_MODEL) == model) return 1;
    }
    return 0;
}

/* ---- object-graph discovery ---------------------------------------------
 * The heap sweep below is only the fallback. The dialog keeps the reveal
 * updater in a private list, but every list on the way to it is reachable
 * from the root Game object:
 *
 *   Game._updaters            List<IUpdater>
 *     ScreenManager           _currentUpdater (+0x50)
 *       BattleScreenUpdater   _updater        (+0x18)
 *         CompositeUpdater    _updaters       (+0x10)
 *         BattleScreensUpdater _updaters      (+0x28)
 *           InventoryDialogUpdater _updaters (+0x20)
 *             InventoryCellsRevealUpdater   (+0x28 -> the model)
 *
 * ScreensUpdater._disposeModels is walked too, because some build paths keep
 * the dialog updater in that map instead of the battle composite. Every list
 * is validated against its backing array before its entries are queued, so a
 * misread field cannot turn the walk into a heap scan. */

static void insta_graph_push(uint64_t* st, int* n, int cap, uint64_t v) {
    int i;
    if (!PL(v) || (v & 7) || *n >= cap) return;
    for (i = 0; i < *n; ++i) if (st[i] == v) return;
    st[(*n)++] = v;
}

/* Queue the entries of `list` when it looks like a List<T>. Returns the
 * element count, or 0 when the pointer is not a validated list. */
static int insta_graph_list(uint64_t list, uint64_t* st, int* n, int cap) {
    uint64_t items;
    int size, alen, i;
    if (!PL(list)) return 0;
    items = rr_u64(list + RR_OFF_LIST_ITEMS);
    size = rr_i32(list + RR_OFF_LIST_SIZE);
    if (!PL(items) || size <= 0 || size > 1024) return 0;
    alen = rr_i32(items + U_ARR_LEN);
    if (alen < size || alen > 4096) return 0;
    for (i = 0; i < size; ++i) {
        uint64_t v = rr_u64(items + U_ARR_DATA + (uint64_t)i * 8);
        if (!PL(v) || !PL(rr_u64(v))) continue;
        insta_graph_push(st, n, cap, v);
    }
    return size;
}

/* ScreensUpdater._disposeModels: Dictionary<IScreenModel,
 * ValueTuple<IUpdater, IDisposable>>. Entries hold the hash/next pair at
 * +0x00, the key at +0x08 and the updater at +0x10; the value tuple is two
 * pointers, so the stride is 0x20. */
static int insta_graph_screen_dict(uint64_t dict, uint64_t* st, int* n, int cap) {
    uint64_t entries;
    int count, i;
    if (!PL(dict)) return 0;
    entries = rr_u64(dict + U_DICT_ENTRIES);
    count = rr_i32(dict + U_DICT_COUNT);
    if (!PL(entries) || count <= 0 || count > 256) return 0;
    for (i = 0; i < count; ++i) {
        uint64_t v = rr_u64(entries + U_ARR_DATA + (uint64_t)i * RR_OFF_DICT_STRIDE + 0x10);
        if (PL(v) && PL(rr_u64(v))) insta_graph_push(st, n, cap, v);
    }
    return count;
}

static int insta_graph_collect(int log, int* out_nodes, int* out_lists) {
    uint64_t st[INSTA_GRAPH_NODES];
    uint64_t found[INSTA_GRAPH_CANDS];
    uint64_t game = PL(g_entry_inst) ? rr_u64(g_entry_inst + 0x28) : 0;
    int n = 0, head = 0, level_end, depth, nfound = 0, lists = 0;

    if (out_nodes) *out_nodes = 0;
    if (out_lists) *out_lists = 0;

    if (PL(game) && class_named(rr_u64(game), "Game"))
        lists += insta_graph_list(rr_u64(game + 0x20), st, &n, INSTA_GRAPH_NODES) ? 1 : 0;

    level_end = n;
    for (depth = 0; depth < INSTA_GRAPH_DEPTH && head < n; ++depth) {
        const int stop = level_end;
        for (; head < stop; ++head) {
            const uint64_t obj = st[head];
            const uint64_t k = rr_u64(obj);
            char nm[96];
            if (!PL(k) || !u_class_name(k, nm, sizeof nm)) continue;
            if (!_stricmp(nm, "InventoryCellsRevealUpdater")) {
                /* Registered even while its cell list is empty: the model
                 * field and the list fill in over the following frames, and
                 * the owner is needed on the very first one. */
                int dup = 0, j;
                if (nfound >= INSTA_GRAPH_CANDS) continue;
                for (j = 0; j < nfound; ++j) if (found[j] == obj) dup = 1;
                if (!dup) found[nfound++] = obj;
                continue;
            }
            if (!_stricmp(nm, "ScreenManager")) {
                uint64_t u = rr_u64(obj + RR_OFF_SCREENMGR_UPDATER);
                if (PL(u)) insta_graph_push(st, &n, INSTA_GRAPH_NODES, u);
                continue;
            }
            if (!_stricmp(nm, "BattleScreenUpdater")) {
                uint64_t u = rr_u64(obj + RR_OFF_BATTLE_SCREEN_UPD);
                if (PL(u)) insta_graph_push(st, &n, INSTA_GRAPH_NODES, u);
                continue;
            }
            if (!_stricmp(nm, "ScreensUpdater")) {
                if (insta_graph_screen_dict(rr_u64(obj + RR_OFF_SCREENS_DISPOSE),
                                            st, &n, INSTA_GRAPH_NODES)) ++lists;
                continue;
            }
            /* Any other updater: probe the four field slots that hold a
             * List<IUpdater> in the harvested hierarchy. Validation keeps
             * this from following non-list fields. */
            if (strstr(nm, "Updater")) {
                int got = 0;
                got += insta_graph_list(rr_u64(obj + 0x10), st, &n, INSTA_GRAPH_NODES) ? 1 : 0;
                got += insta_graph_list(rr_u64(obj + 0x18), st, &n, INSTA_GRAPH_NODES) ? 1 : 0;
                got += insta_graph_list(rr_u64(obj + 0x20), st, &n, INSTA_GRAPH_NODES) ? 1 : 0;
                got += insta_graph_list(rr_u64(obj + 0x28), st, &n, INSTA_GRAPH_NODES) ? 1 : 0;
                lists += got;
                if (log && !_stricmp(nm, "InventoryDialogUpdater")) {
                    uint64_t dl = rr_u64(obj + RR_OFF_INV_DLG_UPDATERS);
                    uint64_t di = PL(dl) ? rr_u64(dl + RR_OFF_LIST_ITEMS) : 0;
                    int dn = PL(dl) ? rr_i32(dl + RR_OFF_LIST_SIZE) : 0;
                    int j;
                    dlog("insta_loot: graph dialog=0x%llX list=0x%llX n=%d",
                         (unsigned long long)obj, (unsigned long long)dl, dn);
                    for (j = 0; j < dn && j < 10; ++j) {
                        char en[96];
                        uint64_t e = rr_u64(di + U_ARR_DATA + (uint64_t)j * 8);
                        dlog("insta_loot: graph dialog[%d]='%s' ref=0x%llX", j,
                             insta_name(e, en, (int)sizeof en),
                             (unsigned long long)(PL(e) ? rr_u64(e + RR_OFF_REVEAL_MODEL_REF) : 0));
                    }
                }
            }
        }
        level_end = n;
    }

    /* Keep the previous set when a walk comes up empty: the dialog briefly
     * clears the updater's cell list while it re-inits it for the next
     * container, and dropping the cached pointer there would lose the very
     * object the next frame needs. Stale entries are harmless because every
     * pick and every write re-validates class, model and cell. */
    if (nfound) {
        memcpy(g_insta_cand, found, sizeof(uint64_t) * (size_t)nfound);
        g_insta_ncand = nfound;
    }
    if (out_nodes) *out_nodes = n;
    if (out_lists) *out_lists = lists;
    /* A failed walk has to explain where it stopped: the node list shows
     * which updaters the root chain actually reached. */
    if (log && !nfound) {
        int j;
        dlog("insta_loot: graph no candidate nodes=%d lists=%d", n, lists);
        for (j = 0; j < n && j < 24; ++j) {
            char en[96];
            dlog("insta_loot: graph node[%d]='%s'", j, insta_name(st[j], en, (int)sizeof en));
        }
    }
    return nfound;
}

/* Best candidate for the model: one whose cell list already references it.
 * The list is the stronger signal: a cell carrying this exact model pointer
 * identifies the live updater even if its own field has not caught up. The
 * model field alone is the transient state right after Init assigns it, so it
 * is used only when no candidate has matching cells yet. */
static uint64_t insta_pick_candidate(uint64_t model) {
    uint64_t by_ref = 0, by_list = 0;
    int i;
    if (!PL(model)) return 0;
    for (i = 0; i < g_insta_ncand; ++i) {
        uint64_t c = g_insta_cand[i];
        int ref_ok, list_ok;
        if (!PL(c) || !class_isa(rr_u64(c), "InventoryCellsRevealUpdater")) continue;
        ref_ok = (rr_u64(c + RR_OFF_REVEAL_MODEL_REF) == model);
        list_ok = insta_list_has_model(c, model);
        if (ref_ok && list_ok) return c;
        if (list_ok && !PL(by_list)) by_list = c;
        if (ref_ok && !PL(by_ref)) by_ref = c;
    }
    return PL(by_list) ? by_list : by_ref;
}

/* Rebuild the candidate set and return the one matching `model`. `force`
 * bypasses the throttle; `throttle` is the minimum gap between walks. */
static uint64_t insta_graph_scan(uint64_t model, int force, DWORD throttle) {
    const DWORD now = GetTickCount();
    uint64_t hit;
    if (!force && (DWORD)(now - g_insta_graph_at) < throttle)
        return PL(model) ? insta_pick_candidate(model) : 0;
    g_insta_graph_at = now;
    {
        int nodes = 0, lists = 0, nfound;
        const int log = PL(model) && !g_insta_graph_dumped;
        nfound = insta_graph_collect(log, &nodes, &lists);
        if (log) {
            g_insta_graph_dumped = 1;
            dlog("insta_loot: graph model=0x%llX nodes=%d lists=%d candidates=%d",
                 (unsigned long long)model, nodes, lists, nfound);
        }
    }
    hit = insta_pick_candidate(model);
    return hit;
}

/* Resumable sweep for the updater that owns `model`. Returns 0 while the
 * sweep is still running and on a miss; the caller retries next frame. */
static uint64_t insta_find_owner(uint64_t model) {
    static uint8_t buf[INSTA_SCAN_CHUNK];
    uint64_t budget = INSTA_SCAN_BUDGET;
    if (!g_nregions) return 0;
    build_region_order();
    if (g_insta_scan_model != model) {
        g_insta_scan_model = model;
        g_insta_scan_region = 0;
        g_insta_scan_off = 0;
    }
    while (g_insta_scan_region < g_scan_order_n) {
        const RR_HEAP* r = &g_regions[g_scan_order[g_insta_scan_region]];
        if (r->size < 0x1000) { ++g_insta_scan_region; g_insta_scan_off = 0; continue; }
        while (g_insta_scan_off + 8 <= r->size) {
            size_t n = (size_t)((r->size - g_insta_scan_off) < INSTA_SCAN_CHUNK
                                ? (r->size - g_insta_scan_off) : INSTA_SCAN_CHUNK);
            n &= ~(size_t)7;
            if (!n) break;
            if (rr_read(r->base + g_insta_scan_off, buf, n)) {
                size_t i;
                for (i = 0; i + 8 <= n; i += 8) {
                    uint64_t v;
                    memcpy(&v, buf + i, 8);
                    if (v != model) continue;
                    if (g_insta_scan_off + i < RR_OFF_REVEAL_MODEL_REF) continue;
                    {
                        uint64_t obj = r->base + g_insta_scan_off + i - RR_OFF_REVEAL_MODEL_REF;
                        uint64_t k = rr_u64(obj);
                        if (PL(k) && class_isa(k, "InventoryCellsRevealUpdater")) {
                            /* The list is filled in Init, before the sweep can
                             * see the object, and it has to contain this very
                             * model: a stale updater with a populated list is
                             * otherwise indistinguishable from the live one. */
                            if (insta_list_has_model(obj, model)) return obj;
                        }
                    }
                }
            }
            g_insta_scan_off += n;
            budget = budget > n ? budget - n : 0;
            if (!budget) return 0;   /* resume from the cursor next frame */
        }
        ++g_insta_scan_region;
        g_insta_scan_off = 0;
    }
    /* A completed sweep restarts from the top so the retry below actually
     * re-reads the heap: the updater is created lazily, after the model. */
    g_insta_scan_region = 0;
    g_insta_scan_off = 0;
    g_insta_sweep_done = 1;
    if (!g_insta_logged) {
        g_insta_logged = 1;
        dlog("insta_loot: sweep found no owner for model=0x%llX regions=%d",
             (unsigned long long)model, g_scan_order_n);
    }
    return 0;   /* full sweep without an owner */
}

/* The root Game object keeps every active IUpdater in one list. The reveal
 * updater is one of them while its dialog is open, so a pointer chase finds it
 * without touching the heap. Returns 0 when the list is unavailable or does
 * not hold an updater built for this model. `log` dumps the list once per
 * model, which is what separates "not registered" from "list moved". */
static uint64_t insta_owner_from_game(uint64_t model, int log) {
    uint64_t game, list, items;
    char nm[96];
    int n, i, shown = 0;

    if (!PL(g_entry_inst)) {
        if (log && g_insta_game_model != model) {
            g_insta_game_model = model;
            dlog("insta_loot: game list unavailable entry=0x%llX",
                 (unsigned long long)g_entry_inst);
        }
        return 0;
    }
    game = rr_u64(g_entry_inst + 0x28);
    if (!PL(game) || !class_isa(rr_u64(game), "Game")) {
        if (log && g_insta_game_model != model) {
            g_insta_game_model = model;
            dlog("insta_loot: game list gate=game entry=0x%llX game=0x%llX chain='%s'",
                 (unsigned long long)g_entry_inst, (unsigned long long)game,
                 insta_chain(game, nm, (int)sizeof nm));
        }
        return 0;
    }
    list = rr_u64(game + 0x20);
    items = PL(list) ? rr_u64(list + RR_OFF_LIST_ITEMS) : 0;
    n = PL(list) ? rr_i32(list + RR_OFF_LIST_SIZE) : 0;
    if (!PL(items) || n <= 0 || n > 4096) {
        if (log && g_insta_game_model != model) {
            g_insta_game_model = model;
            dlog("insta_loot: game list gate=list game=0x%llX list=0x%llX items=0x%llX n=%d",
                 (unsigned long long)game, (unsigned long long)list,
                 (unsigned long long)items, n);
        }
        return 0;
    }
    if (log && g_insta_game_model != model) {
        g_insta_game_model = model;
        dlog("insta_loot: game updaters game=0x%llX list=0x%llX items=0x%llX n=%d",
             (unsigned long long)game, (unsigned long long)list,
             (unsigned long long)items, n);
    }
    for (i = 0; i < n; ++i) {
        uint64_t it = rr_u64(items + U_ARR_DATA + (uint64_t)i * 8);
        if (!PL(it)) continue;
        if (class_isa(rr_u64(it), "InventoryCellsRevealUpdater") &&
            rr_u64(it + RR_OFF_REVEAL_MODEL_REF) == model) {
            if (log) dlog("insta_loot: game list hit i=%d owner=0x%llX model=0x%llX",
                          i, (unsigned long long)it, (unsigned long long)model);
            return it;
        }
        if (log && g_insta_game_model == model && shown < 12) {
            dlog("insta_loot: game updater[%d]=0x%llX class='%s'", i,
                 (unsigned long long)it, insta_name(it, nm, (int)sizeof nm));
            ++shown;
        }
    }
    return 0;
}

/* Fast-forward the loot reveal. Returns 1 on the frame a cell is completed.
 * Called from the render thread, so every read and write is a single aligned
 * word; the game thread sees either the old state or 3, never a mix. */
int rr_loot_insta_tick(void) {
    BR_Config* cfg = br_get();
    uint64_t bm, dialog, current, model, list, items, slot_obj, owner;
    unsigned scene = g_scene_generation;
    char nm[128];
    int n, i, slot, count, state, fresh;

    if (!cfg || !cfg->insta_loot) { insta_reset(); return 0; }
    /* The dialog and its updater belong to one scene. A transition publishes a
     * new world before the worker refreshes the battle pointers; every cached
     * address from the previous scene must be dropped at that boundary. */
    if (g_insta_world != g_world) {
        insta_reset();
        g_insta_world = g_world;
    }
    bm = g_battle_model;
    if (!PL(g_world) || rr_u64(g_world) != g_k_world ||
        !PL(g_battle) || !PL(bm) ||
        rr_u64(g_battle + RR_OFF_BATTLE_WORLD) != g_world ||
        !u_is(bm, "BattleModel") ||
        rr_u64(bm + RR_OFF_BATTLE_ENTITIES) != g_battle) {
        if (insta_diag(1))
            dlog("insta_loot: gate=no_battle_model bm=0x%llX battle=0x%llX world=0x%llX",
                 (unsigned long long)bm, (unsigned long long)g_battle,
                 (unsigned long long)g_world);
        return 0;
    }
    dialog = rr_u64(bm + RR_OFF_INV_DIALOG_MODEL);
    if (!class_isa(PL(dialog) ? rr_u64(dialog) : 0, "InventoryDialogModel")) {
        if (insta_diag(2))
            dlog("insta_loot: gate=dialog bm=0x%llX dialog=0x%llX chain='%s'",
                 (unsigned long long)bm, (unsigned long long)dialog,
                 insta_chain(dialog, nm, (int)sizeof nm));
        return 0;
    }
    current = rr_u64(dialog + RR_OFF_INV_CURRENT_MODEL);
    if (!class_isa(PL(current) ? rr_u64(current) : 0, "CurrentInventoryModel")) {
        if (insta_diag(3))
            dlog("insta_loot: gate=current dialog=0x%llX current=0x%llX chain='%s'",
                 (unsigned long long)dialog, (unsigned long long)current,
                 insta_chain(current, nm, (int)sizeof nm));
        return 0;
    }

    /* Prewarm as soon as the inventory dialog is open, before a container
     * model is published: the graph walk is a hundred pointer reads, so the
     * updater is already cached when the first reveal starts instead of being
     * discovered after the animation has run for seconds. */
    if (!PL(g_insta_owner) ||
        !class_isa(rr_u64(g_insta_owner), "InventoryCellsRevealUpdater"))
        insta_graph_scan(0, 0, INSTA_GRAPH_IDLE_MS);

    model = rr_u64(current + RR_OFF_INV_REVEAL_MODEL);
    if (!class_isa(PL(model) ? rr_u64(model) : 0, "RevealContainerModel")) {
        /* The idle inventory dialog publishes a DummyRevealContainerModel.
         * That is the normal no-container state, not an error: report it once
         * per instance and keep the once-a-second diagnostic for anything
         * else that is not a reveal model. */
        if (PL(model) && u_is(model, "DummyRevealContainerModel")) {
            if (g_insta_dummy_model != model) {
                g_insta_dummy_model = model;
                dlog("insta_loot: idle model=0x%llX class=DummyRevealContainerModel",
                     (unsigned long long)model);
            }
        } else if (insta_diag(4)) {
            dlog("insta_loot: gate=reveal current=0x%llX model=0x%llX chain='%s'",
                 (unsigned long long)current, (unsigned long long)model,
                 insta_chain(model, nm, (int)sizeof nm));
        }
        return 0;
    }

    /* The parent updater usually outlives the container: the dialog re-inits
     * the same instance with the next RevealContainerModel. Keep the cached
     * owner and the graph candidates across model changes; only the
     * per-model counters reset. */
    fresh = (model != g_insta_model);
    if (fresh) {
        g_insta_model = model;
        g_insta_miss = 0;
        g_insta_wrote = 0;
        g_insta_scan_model = 0;
        g_insta_scan_region = 0;
        g_insta_scan_off = 0;
        g_insta_sweep_done = 0;
        g_insta_next_try = 0;
        g_insta_logged = 0;
        g_insta_sweep_log_model = 0;
        dlog("insta_loot: model=0x%llX slot=%d count=%d owner=0x%llX",
             (unsigned long long)model, rr_i32(model + RR_OFF_REVEAL_SLOT),
             rr_i32(model + RR_OFF_REVEAL_COUNT), (unsigned long long)g_insta_owner);
    }
    slot = rr_i32(model + RR_OFF_REVEAL_SLOT);
    count = rr_i32(model + RR_OFF_REVEAL_COUNT);

    /* Slot indexes a grid cell and count is the number of live contents.
     * Values outside a sane grid mean the model is uninitialised or recycled. */
    if (slot < 0 || slot > 1024) {
        if (insta_diag(5))
            dlog("insta_loot: gate=slot model=0x%llX slot=%d count=%d",
                 (unsigned long long)model, slot, count);
        return 0;
    }
    /* Nothing is live, so there is no cell to complete. */
    if (count <= 0 || count > 512) {
        if (insta_diag(6))
            dlog("insta_loot: gate=count model=0x%llX slot=%d count=%d",
                 (unsigned long long)model, slot, count);
        g_insta_miss = 0;
        return 0;
    }

    /* Resolve the updater through the object graph before touching the heap.
     * A cached owner is reused when its cell list already names this model,
     * or after the model-change frame when its own reference does. The change
     * frame itself always rebuilds the graph: a recycled model address must
     * not let a dead updater's stale reference pass as the live one. Every
     * write below re-validates the model and the cell, so a cached instance
     * can never be written through once it stops being the live one. */
    owner = 0;
    if (PL(g_insta_owner) &&
        class_isa(rr_u64(g_insta_owner), "InventoryCellsRevealUpdater") &&
        (insta_list_has_model(g_insta_owner, model) ||
         (!fresh && rr_u64(g_insta_owner + RR_OFF_REVEAL_MODEL_REF) == model)))
        owner = g_insta_owner;
    if (!PL(owner)) {
        uint64_t from_graph = insta_graph_scan(model, fresh, 50u);
        if (PL(from_graph)) owner = from_graph;
    }
    if (!PL(owner) && g_insta_game_model != model) {
        uint64_t from_game = insta_owner_from_game(model, 1);
        if (PL(from_game) && insta_list_has_model(from_game, model)) owner = from_game;
    }
    if (PL(owner)) {
        if (owner != g_insta_owner) {
            g_insta_owner = owner;
            g_insta_wrote = 0;
            dlog("insta_loot owner(graph)=0x%llX model=0x%llX slot=%d count=%d",
                 (unsigned long long)owner, (unsigned long long)model, slot, count);
        }
    }

    if (PL(owner) &&
        class_isa(rr_u64(owner), "InventoryCellsRevealUpdater")) {
        list = rr_u64(owner + RR_OFF_REVEAL_UPDATERS);
        items = PL(list) ? rr_u64(list + RR_OFF_LIST_ITEMS) : 0;
        n = PL(list) ? rr_i32(list + RR_OFF_LIST_SIZE) : 0;
        if (PL(items) && n > 0 && n <= 512) {
            for (i = 0; i < n; ++i) {
                slot_obj = rr_u64(items + U_ARR_DATA + (uint64_t)i * 8);
                if (!PL(slot_obj)) continue;
                if (rr_u64(slot_obj + RR_OFF_SLOT_MODEL) != model) continue;
                if (rr_i32(slot_obj + RR_OFF_SLOT_INDEX) != slot) continue;
                if (!PL(rr_u64(slot_obj + RR_OFF_SLOT_CONTENT))) continue;
                if (!class_isa(rr_u64(slot_obj), "InventoryCellsRevealSlotUpdater")) continue;
                /* The scene can change between the top of the tick and this
                 * write; the owner, the cell and the model must still agree. */
                if (g_insta_world != g_world || g_insta_model != model ||
                    scene != g_scene_generation ||
                    rr_u64(slot_obj + RR_OFF_SLOT_MODEL) != model ||
                    rr_i32(model + RR_OFF_REVEAL_SLOT) != slot ||
                    rr_i32(model + RR_OFF_REVEAL_COUNT) != count ||
                    rr_i32(slot_obj + RR_OFF_SLOT_INDEX) != slot) return 0;
                g_insta_miss = 0;
                state = rr_i32(slot_obj + RR_OFF_SLOT_STATE);
                if (state >= 3) return 0;
                {
                    int32_t three = 3;
                    if (rr_write(slot_obj + RR_OFF_SLOT_STATE, &three, sizeof three)) {
                        if (!g_insta_wrote) {
                            g_insta_wrote = 1;
                            dlog("insta_loot: first cell slot=%d cells=%d state=%d",
                                 slot, n, state);
                        }
                        return 1;
                    }
                    if (insta_diag(13))
                        dlog("insta_loot: gate=write slot=%d cell=0x%llX state=%d",
                             slot, (unsigned long long)slot_obj, state);
                }
                return 0;
            }
            /* The cached list is populated but holds nothing for this model
             * and slot. Dump the first entries: this separates a stale owner
             * from a slot whose model/slot/content has not initialised yet. */
            if (insta_diag(7)) {
                int shown = 0;
                dlog("insta_loot: gate=no_cell slot=%d count=%d n=%d owner=0x%llX model=0x%llX",
                     slot, count, n, (unsigned long long)owner,
                     (unsigned long long)model);
                for (i = 0; i < n && shown < 6; ++i) {
                    slot_obj = rr_u64(items + U_ARR_DATA + (uint64_t)i * 8);
                    if (!PL(slot_obj)) continue;
                    dlog("insta_loot: cell[%d] obj=0x%llX idx=%d state=%d model_match=%d content=0x%llX class='%s'",
                         i, (unsigned long long)slot_obj,
                         rr_i32(slot_obj + RR_OFF_SLOT_INDEX),
                         rr_i32(slot_obj + RR_OFF_SLOT_STATE),
                         rr_u64(slot_obj + RR_OFF_SLOT_MODEL) == model ? 1 : 0,
                         (unsigned long long)rr_u64(slot_obj + RR_OFF_SLOT_CONTENT),
                         insta_name(slot_obj, nm, (int)sizeof nm));
                    ++shown;
                }
            }
        } else if (insta_diag(8)) {
            dlog("insta_loot: gate=list owner=0x%llX list=0x%llX items=0x%llX n=%d",
                 (unsigned long long)owner, (unsigned long long)list,
                 (unsigned long long)items, n);
        }
    } else if (PL(g_insta_owner) &&
               !class_isa(rr_u64(g_insta_owner), "InventoryCellsRevealUpdater")) {
        /* Only a recycled pointer is dropped; a valid updater whose model
         * reference still names the previous container is kept for reuse. */
        g_insta_owner = 0;
    }

    /* The updater is known and its list belongs to this model; the cells are
     * simply still being built (Init fills them a frame or two after the
     * model appears). Wait for them instead of starting a heap sweep that
     * would duplicate discovery the graph has already finished. */
    if (PL(owner) && class_isa(rr_u64(owner), "InventoryCellsRevealUpdater")) {
        if (insta_diag(14))
            dlog("insta_loot: gate=pending slot=%d count=%d owner=0x%llX",
                 slot, count, (unsigned long long)owner);
        return 0;
    }

    /* Nothing matched. A model that is still being built gets a short grace
     * period; after that the heap is swept for the owner again, one budgeted
     * slice per frame. A sweep that ends empty waits a second before the next
     * attempt, so an idle dialog costs nothing. */
    if (++g_insta_miss < INSTA_GRACE) {
        if (insta_diag(9))
            dlog("insta_loot: gate=grace miss=%d slot=%d count=%d owner=0x%llX",
                 g_insta_miss, slot, count, (unsigned long long)g_insta_owner);
        return 0;
    }
    if (g_insta_sweep_done) {
        g_insta_sweep_done = 0;
        g_insta_next_try = GetTickCount() + INSTA_RETRY_MS;
        if (insta_diag(10))
            dlog("insta_loot: gate=sweep_retry slot=%d count=%d owner=0x%llX",
                 slot, count, (unsigned long long)g_insta_owner);
        return 0;
    }
    if (g_insta_next_try && (DWORD)(GetTickCount() - g_insta_next_try) < 0x80000000u) {
        if (insta_diag(11))
            dlog("insta_loot: gate=retry_wait slot=%d count=%d owner=0x%llX",
                 slot, count, (unsigned long long)g_insta_owner);
        return 0;
    }
    if (!g_nregions) {
        if (insta_diag(12))
            dlog("insta_loot: gate=no_regions slot=%d count=%d", slot, count);
        return 0;   /* the scan pass publishes them */
    }
    if (g_insta_sweep_log_model != model) {
        g_insta_sweep_log_model = model;
        dlog("insta_loot: sweep start model=0x%llX regions=%d owner=0x%llX",
             (unsigned long long)model, g_scan_order_n,
             (unsigned long long)g_insta_owner);
    }
    {
        uint64_t found = insta_find_owner(model);
        if (PL(found)) {
            int same = (found == g_insta_owner);
            g_insta_owner = found;
            g_insta_miss = 0;
            g_insta_wrote = 0;
            /* The next sweep must start at the top again: this one stopped
             * wherever the owner happened to sit in the heap. */
            g_insta_scan_region = 0;
            g_insta_scan_off = 0;
            if (same) {
                /* The cached owner is the only match: keep walking its list
                 * every frame, but do not sweep the heap again for a while. */
                g_insta_next_try = GetTickCount() + INSTA_RETRY_MS;
            } else {
                g_insta_next_try = 0;
                dlog("insta_loot owner=0x%llX model=0x%llX slot=%d count=%d",
                     (unsigned long long)g_insta_owner, (unsigned long long)model,
                     slot, count);
            }
        }
    }
    return 0;
}

/* Clear addresses and caches tied to the previous process before discovery
 * in a new attachment. Heap addresses from the old process are not reusable
 * even if its replacement has the same executable name.
 */
void game_reattach_reset(void) {
    ++g_scene_generation;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    g_ncache = 0;
    g_nvehicles = 0;
    g_nloot[0] = g_nloot[1] = 0;
    g_nworld_markers = 0; g_markers_world = 0; g_markers_stamp = 0;
    g_nloot_ents = 0; g_loot_ents_world = 0; g_loot_ents_stamp = 0;
    g_nhide_objects = 0;
    memset(&g_hide_snapshot,0,sizeof(g_hide_snapshot));
    g_hide_world = 0;
    g_hide_stamp = 0;
    g_loot_world[0] = g_loot_world[1] = 0;
    g_loot_stamp[0] = g_loot_stamp[1] = 0;
    g_vehicle_world = 0;
    g_vehicle_generation++;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    g_world = 0;
    g_cam_obj = 0;
    g_k_world = 0;
    g_k_char = 0;
    g_k_cam = 0;
    g_k_battle = 0;
    g_battle = 0;
    g_battle_model = 0;
    insta_reset();
    g_views_updater = 0;
    g_aim_updater = 0;
    g_saved_pid = 0;
    g_saved_world = 0;
    g_nregions = 0;
    g_nheap = 0;
}

/* Address of the local player's BattleCharacterModel, 0 when the roster is not
 * published yet. Read-only view of the cache under the same lock the scan
 * worker uses. */
uint64_t rr_local_player(void) {
    uint64_t obj = 0;
    int i;
    if (!g_cs_ready) return 0;
    EnterCriticalSection(&g_cache_cs);
    for (i = 0; i < g_ncache; ++i)
        if (g_cache[i].local) { obj = g_cache[i].obj; break; }
    LeaveCriticalSection(&g_cache_cs);
    return obj;
}

int rr_loot_snapshot(RR_LOOT_ENT* out, int max) {    int total = 0, slot;
    if (!out || max <= 0 || !g_cs_ready) return 0;
    for (slot = 0; slot < 2 && total < max; ++slot) {
        int i, n;
        EnterCriticalSection(&g_cache_cs);
        n = g_nloot[slot];
        if (n > RR_MAX_LOOT) n = RR_MAX_LOOT;
        for (i = 0; i < n && total < max; ++i) {
            const LOOT_CACHE* s = &g_loot[slot][i];
            RR_LOOT_ENT* d = &out[total++];
            memset(d, 0, sizeof(*d));
            d->obj = s->obj; d->desc = s->desc;
            d->loot = s->loot; d->inv = s->inv;
            d->pos_addr = s->pos_addr; d->flag_addr = s->flag_addr;
            d->id = s->id; d->kind = s->kind; d->rarity = s->rarity; d->pos = s->pos;
            strncpy(d->name, s->name, sizeof(d->name) - 1);
        }
        LeaveCriticalSection(&g_cache_cs);
    }
    return total;
}

int rr_loot_refresh(RR_LOOT_DEBUG* dbg) {
    uint64_t dict;
    int used;

    if (dbg) {
        memset(dbg, 0, sizeof(*dbg));
        dbg->world = g_world;
        dbg->entries_nodes = -1;
        dbg->entries_loose = -1;
    }
    if (!PL(g_world)) return 0;

    dict = rr_u64(g_world + 0xB0);            /* nodes */
    if (dbg) dbg->dict_nodes = dict;
    if (PL(dict)) {
        used = -1;
        if (rr_read(dict + U_DICT_COUNT, &used, 4) && dbg) dbg->entries_nodes = used;
    }
    dict = rr_u64(g_world + 0xA0);            /* loose loot */
    if (dbg) dbg->dict_loose = dict;
    if (PL(dict)) {
        used = -1;
        if (rr_read(dict + U_DICT_COUNT, &used, 4) && dbg) dbg->entries_loose = used;
    }

    /* Both kinds, because the caller does not know which one it wants and each
     * one writes only its own slot. */
    cache_loot(1);
    cache_loot(2);

    if (dbg) {
        int s;
        for (s = 0; s < 2; ++s) {
            int seen = g_loot_stat[s][LST_SEEN];
            int emp = g_loot_stat[s][LST_EMPTY];
            int bad = seen - g_nloot[s] - emp;
            if (bad < 0) bad = 0;
            if (s == 0) { dbg->loose_seen = seen; dbg->loose_empty = emp; dbg->loose_bad = bad; }
            else        { dbg->nodes_seen = seen; dbg->nodes_empty = emp; dbg->nodes_bad = bad; }
        }
        dbg->cached = g_nloot[0] + g_nloot[1];
    }
    return g_nloot[0] + g_nloot[1];
}

/* Count a vehicle's seat flags only if every entry can be read and validated.
 * A failed read is unknown, not evidence that the vehicle is empty. */
static int vehicle_seat_count(uint64_t seats, int* occupied) {
    if (!PL(seats) || !class_named(rr_u64(seats), "VehicleSeatsModel")) return 0;
    uint64_t map=rr_u64(seats+RR_OFF_SEATS_DATA);
    if (!PL(map) || !class_named(rr_u64(map), "ReferenceMapData`2")) return 0;
    uint64_t list=rr_u64(map+0x18);
    if (!PL(list) || !class_named(rr_u64(list), "List`1")) return 0;
    int n=-1; uint64_t array=rr_u64(list+0x10), length=0;
    if (!rr_read(list+0x18,&n,4) || n<1 || n>32 || !PL(array) ||
        !rr_read(array+0x18,&length,8) || length<(uint64_t)n || length>256) return 0;
    uint64_t items[32];
    if (!rr_read(array+0x20,items,(size_t)n*sizeof(items[0]))) return 0;
    int count=0;
    for (int i=0;i<n;++i) {
        uint64_t seat=items[i];
        if (!PL(seat) || !class_named(rr_u64(seat),"VehicleSeatData")) return 0;
        uint64_t flag=rr_u64(seat+RR_OFF_SEAT_OCCUPIED);
        uint8_t value=255;
        if (!PL(flag) || !class_named(rr_u64(flag),"BoolData") ||
            !rr_read(flag+0x18,&value,1) || value>1) return 0;
        if (value) {
            uint64_t iddata=rr_u64(seat+RR_OFF_SEAT_ENTITY_ID); int32_t id=-1;
            if (!PL(iddata) || !rr_read(iddata+0x18,&id,4) || id<0) return 0;
            ++count;
        }
    }
    *occupied=count; return 1;
}

static void cache_vehicle_render_root(VEH_CACHE* vehicle, uint64_t transform) {
    if (!u_is(transform, "Transform")) return;
    uint64_t native = rr_u64(transform + 0x10);
    uint64_t hierarchy = PL(native) ? rr_u64(native + 0x28) : 0;
    int index = PL(native) ? rr_i32(native + 0x30) : -1;
    int capacity = PL(hierarchy) ? rr_i32(hierarchy + 0x10) : 0;
    if (capacity <= 0 || capacity > 65536 || index < 0 || index >= capacity) return;
    uint64_t arrays[4];
    if (!rr_read(hierarchy + 0x18, arrays, sizeof(arrays)) || !PL(arrays[0]) ||
        !PL(arrays[1]) || !PL(arrays[3]) || rr_u64(arrays[3] + (uint64_t)index * 8) != native) return;
    int depth = 0;
    while (index >= 0 && index < capacity && depth < RR_VEHICLE_POSE_DEPTH) {
        vehicle->render_trs[depth++] = arrays[0] + (uint64_t)index * sizeof(MESH_TRS);
        if (!rr_read(arrays[1] + (uint64_t)index * sizeof(index), &index, sizeof(index))) return;
    }
    if (index == -1) {
        vehicle->render_depth = depth;
        vehicle->render_transform = transform;
        vehicle->render_native = native;
        vehicle->render_hierarchy = hierarchy;
        vehicle->render_index = rr_i32(native + 0x30);
        vehicle->render_view_at = GetTickCount();
    }
}

/* Match model IDs to the vehicle roots used by the rendered scene. */
static void cache_vehicle_views(VEH_CACHE* vehicles, int count) {
    uint64_t updater=g_views_updater, battle=g_battle;
    if (!views_updater_valid(updater,battle) || rr_u64(battle+RR_OFF_BATTLE_WORLD)!=g_world) return;
    for (int kind=0;kind<2;++kind) {
        uint64_t dict=rr_u64(updater+(kind?RR_OFF_VIEWS_HELICOPTERS:RR_OFF_VIEWS_CARS)), entries=0;
        int n=0,stride=0;
        if (!u_dict(dict,&n,&entries,&stride) || n>4096 || stride!=0x18) continue;
        for (int i=0;i<n;++i) {
            uint8_t entry[0x18]; int32_t id; uint64_t view;
            if (!rr_read(entries+(uint64_t)i*0x18,entry,sizeof(entry))) break;
            memcpy(&id,entry+8,4); memcpy(&view,entry+0x10,8);
            if (!PL(view)) continue;
            int j; for (j=0;j<count;++j) if (vehicles[j].kind==kind && vehicles[j].id==id) break;
            if (j==count || !class_named(rr_u64(view),kind?"HelicopterEntityView":"CarEntityView")) continue;
            if (br_get()->vehicle_chams)
                cache_vehicle_render_root(&vehicles[j], rr_u64(view + (kind ? 0x30 : 0x28)));
#ifdef RR_PORT_DIAGNOSTICS
            if (!br_get()->show_vehicles) continue;
            uint64_t ve=rr_u64(view+0x20);
            if (!PL(ve) || !class_named(rr_u64(ve),"VehicleEntityView")) continue;
            uint64_t marker=rr_u64(ve+0x58);
            if (!PL(marker) || !class_named(rr_u64(marker),"VehicleMarkerRootView")) continue;
            uint64_t tr=rr_u64(marker+0x20);
            if (!PL(tr) || !class_named(rr_u64(tr),"Transform")) continue;
            uint64_t native=rr_u64(tr+0x10), h=PL(native)?rr_u64(native+0x28):0;
            int idx=PL(native)?rr_i32(native+0x30):-1;
            int capacity=PL(h)?rr_i32(h+0x10):0;
            uint64_t pointers=PL(h)?rr_u64(h+0x30):0;
            if (capacity<1 || capacity>2048 || idx<0 || idx>=capacity || !PL(pointers) ||
                rr_u64(pointers+(uint64_t)idx*8)!=native) continue;
            vehicles[j].marker_transform=tr; vehicles[j].marker_native=native;
            vehicles[j].marker_h=h; vehicles[j].marker_idx=idx;
#endif
        }
    }
}

/* Authoritative world dictionaries contain only currently replicated cars and
 * helicopters. Validate both dictionary key and object ID before publishing. */
static void vehicle_owner_role(uint64_t object, int kind, char* role, size_t capacity) {
    if (!capacity) return;
    role[0] = 0;
    uint64_t model = rr_u64(object + (kind ? RR_OFF_HELI_OWNER_ROLE : RR_OFF_CAR_OWNER_ROLE));
    if (!u_is(model, "PrimitiveModel`1")) return;
    uint64_t data = rr_u64(model + 0x10);
    if (!u_is(data, "ReferenceData`1")) return;
    uint64_t description = rr_u64(data + RR_OFF_REF_VALUE);
    if (!u_is(description, "PlayerRoleDescription")) return;
    if (!u_string(rr_u64(description + RR_OFF_DESC_NAME), role, capacity)) role[0] = 0;
}

/* CharacterOwner identifies the owner, independently of ControlOwner/seats.
 * The public ID is direct primitive data, not a PrimitiveModel wrapper. */
static int vehicle_owner_id(uint64_t object, int kind, int64_t* out) {
    if (!out) return 0;
    *out = 0;
    if (kind < 0 || kind > 1 || !u_is(object, kind ? "HelicopterModel" : "CarModel")) return 0;
    unsigned offset = kind ? RR_OFF_HELI_CHARACTER_OWNER : RR_OFF_CAR_CHARACTER_OWNER;
    uint64_t model = rr_u64(object + offset);
    if (!u_is(model, "VehicleOwnerModel")) return 0;
    uint64_t data = rr_u64(model + RR_OFF_VEHICLE_OWNER_PUBLIC);
    int64_t id, empty;
    if (!PL(data) || !PL(rr_u64(data)) ||
        !rr_read(data + RR_OFF_PRIM_VALUE, &id, sizeof(id)) ||
        !rr_read(model + RR_OFF_VEHICLE_OWNER_EMPTY, &empty, sizeof(empty)) ||
        rr_u64(object + offset) != model || rr_u64(model + RR_OFF_VEHICLE_OWNER_PUBLIC) != data) return 0;
    if (id != empty && id <= 0) return 0;
    *out = id == empty ? 0 : id;
    return 1;
}

/* Resolve all owners once per vehicle scan. Slots can name owners whose
 * character model is outside the current ESP roster. No private IDs are read. */
static void cache_vehicle_owner_names(VEH_CACHE* vehicles, int count) {
    uint64_t world = g_world, battle = g_battle;
    int pending = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < count; ++i) {
        VEH_CACHE* v = &vehicles[i];
        v->owner_name[0] = 0;
        if (!v->owner_known || v->owner_public_id <= 0) continue;
        for (int j = 0; j < g_ncache; ++j) {
            if (g_cache[j].public_id != v->owner_public_id) continue;
            if (g_cache[j].local) snprintf(v->owner_name, sizeof(v->owner_name), "YOU");
            else snprintf(v->owner_name, sizeof(v->owner_name), "%s", g_cache[j].name);
            break;
        }
        pending |= !v->owner_name[0];
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!pending || !PL(world) || !u_is(battle, "BattleEntitiesModel") ||
        rr_u64(battle + RR_OFF_BATTLE_WORLD) != world) return;
    uint64_t slots = rr_u64(battle + RR_OFF_BATTLE_SLOTS);
    uint64_t dict = PL(slots) ? rr_u64(slots + 0x18) : 0, entries = 0;
    int n = 0, stride = 0;
    if (!u_dict(dict, &n, &entries, &stride) || n < 0 || n > 4096 || stride != 0x18) return;
    for (int i = 0; i < n; ++i) {
        uint8_t row[0x18]; int32_t hash, key, id; uint64_t slot;
        if (!rr_read(entries + (uint64_t)i * 0x18, row, sizeof(row))) break;
        memcpy(&hash, row, 4); memcpy(&key, row + 8, 4); memcpy(&slot, row + 0x10, 8);
        if (hash < 0 || !PL(slot)) continue;
        uint64_t data = rr_u64(slot + RR_OFF_SLOT_DATA);
        if (!u_is(data, "BattleCharacterSlotData")) continue;
        uint64_t entity_data = rr_u64(data + RR_OFF_SLOT_ENTITY_ID);
        if (!PL(entity_data) || !rr_read(entity_data + RR_OFF_PRIM_VALUE, &id, sizeof(id)) || id != key) continue;
        uint64_t public_data = rr_u64(data + RR_OFF_SLOT_PUBLIC_ID);
        int64_t public_id = 0;
        if (!PL(public_data) || !PL(rr_u64(public_data)) ||
            !rr_read(public_data + RR_OFF_PRIM_VALUE, &public_id, sizeof(public_id)) || public_id <= 0) continue;
        char name[RR_NAME_MAX] = {0};
        int needed = 0;
        for (int j = 0; j < count; ++j)
            needed |= vehicles[j].owner_known && vehicles[j].owner_public_id == public_id && !vehicles[j].owner_name[0];
        if (!needed) continue;
        /* Nickname moved from BattleCharacterSlotData to a String field on
         * BattleCharacterSlotModel in the 2026-12-01 build; the slot data now
         * starts at EntityId and no longer carries it. */
        uint64_t nickname = rr_u64(slot + RR_OFF_SLOT_NICKNAME);
        if (!u_string(nickname, name, sizeof(name)) || !name[0]) continue;
        if (world != g_world || battle != g_battle || rr_u64(battle + RR_OFF_BATTLE_WORLD) != world) break;
        for (int j = 0; j < count; ++j)
            if (vehicles[j].owner_known && vehicles[j].owner_public_id == public_id && !vehicles[j].owner_name[0])
                snprintf(vehicles[j].owner_name, sizeof(vehicles[j].owner_name), "%s", name);
    }
}

static void cache_vehicles(void) {
    uint64_t world = g_world, klass = 0;
    if (!PL(world) || !rr_read(world, &klass, 8) || klass != g_k_world) return;
    int count = 0;
    for (int kind = 0; kind < 2; ++kind) {
        int begin = count, failed = 0;
        uint64_t dict = rr_u64(world + (kind ? RR_OFF_WEM_HELICOPTERS : RR_OFF_WEM_CARS));
        int used = 0;
        if (!rr_ok() || (dict && (!PL(dict) || !rr_read(dict + U_DICT_COUNT, &used, 4) || used < 0 || used > 4096))) failed = 1;
        int n = 0, stride = 0; uint64_t entries = 0;
        if (!failed && used && (!u_dict(dict, &n, &entries, &stride) || stride != 0x18 || n != used)) failed = 1;
        for (int i = 0; !failed && i < n && count < RR_MAX_VEHICLES; ++i) {
            uint8_t entry[0x18], head[(RR_OFF_CAR_ID > RR_OFF_HELI_ID ? RR_OFF_CAR_ID : RR_OFF_HELI_ID) + 4];
            int32_t key, id; uint64_t obj, k;
            if (!rr_read(entries + (uint64_t)i * 0x18, entry, sizeof(entry))) { failed = 1; break; }
            memcpy(&key, entry + 8, 4); memcpy(&obj, entry + 0x10, 8);
            if (!PL(obj) || !rr_read(obj, head, sizeof(head))) continue;
            memcpy(&k, head, 8); memcpy(&id, head + (kind ? RR_OFF_HELI_ID : RR_OFF_CAR_ID), 4);
            if (id != key || !class_named(k, kind ? "HelicopterModel" : "CarModel")) continue;
            uint64_t tr = rr_u64(obj + (kind ? RR_OFF_HELI_TRANSFORM : RR_OFF_CAR_TRANSFORM));
            if (!PL(tr)) continue;
            VEH_CACHE* v = &g_vehicles_stage[count];
            memset(v, 0, sizeof(*v));
            v->obj = obj; v->klass = k; v->tr = tr; v->id = id; v->kind = kind;
            vehicle_owner_role(obj, kind, v->role, sizeof(v->role));
            if (br_get()->show_vehicle_markers && br_get()->show_vehicle_owner)
                v->owner_known = vehicle_owner_id(obj, kind, &v->owner_public_id);
            int want_seats = br_get()->show_vehicle_markers && br_get()->show_vehicle_occupants;
#ifdef RR_PORT_DIAGNOSTICS
            want_seats |= br_get()->show_vehicles;
#endif
            if (want_seats) {
                uint64_t seats=rr_u64(obj+(kind?RR_OFF_HELI_SEATS:RR_OFF_CAR_SEATS));
                v->occupants_known=vehicle_seat_count(seats,&v->occupants);
            }
            uint64_t desc = rr_u64(obj + (kind ? RR_OFF_HELI_DESC : RR_OFF_CAR_DESC));
            uint64_t name = PL(desc) ? rr_u64(desc + 0x10) : 0;
            if (PL(name)) u_string(name, v->name, sizeof(v->name));
            if (!v->name[0]) snprintf(v->name, sizeof(v->name), "%s", kind ? "HELICOPTER" : "CAR");
            ++count;
        }
        if (failed) {
            count = begin;
            if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
            for (int i = 0; g_vehicle_world == world && i < g_nvehicles && count < RR_MAX_VEHICLES; ++i)
                if (g_vehicles[i].kind == kind) {
                    g_vehicles_stage[count] = g_vehicles[i];
                    g_vehicles_stage[count].occupants_known=0;
                    g_vehicles_stage[count].owner_known=0;
                    g_vehicles_stage[count].owner_public_id=0;
                    g_vehicles_stage[count].owner_name[0]=0;
                    g_vehicles_stage[count++].occupants=0;
                }
            if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
        }
    }
    if (world != g_world) return;
    if (br_get()->show_vehicle_markers && br_get()->show_vehicle_owner)
        cache_vehicle_owner_names(g_vehicles_stage, count);
    for (int i = 0; i < count; ++i) g_vehicles_stage[i].render_depth = 0;
    cache_vehicle_views(g_vehicles_stage,count);
    if (world != g_world) return;
    static VEH_CACHE previous_vehicles[RR_MAX_VEHICLES];
    int previous_count=0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    if (g_vehicle_world == world) {
        previous_count=g_nvehicles;
        if (previous_count>0) memcpy(previous_vehicles,g_vehicles,
                                     (size_t)previous_count*sizeof(previous_vehicles[0]));
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    /* Keep a recently validated render root through an incomplete view-table
     * refresh. The model, transform, hierarchy and native slot must still
     * match; sampling validates the TRS chain again before it is drawn. */
    for (int i=0; i<count; ++i) {
        VEH_CACHE* v=&g_vehicles_stage[i];
        if (v->render_depth) continue;
        for (int j=0; j<previous_count; ++j) {
            const VEH_CACHE* old=&previous_vehicles[j];
            if (old->obj!=v->obj || old->id!=v->id || old->kind!=v->kind ||
                !old->render_depth || !old->render_view_at ||
                GetTickCount()-old->render_view_at>1500) continue;
            uint64_t h=old->render_hierarchy, native=old->render_native;
            int capacity=PL(h)?rr_i32(h+0x10):0;
            uint64_t slots=PL(h)?rr_u64(h+0x30):0;
            if (old->render_index<0 || old->render_index>=capacity || capacity>65536 ||
                !PL(slots) || rr_u64(old->render_transform+0x10)!=native ||
                rr_u64(native+0x28)!=h || rr_i32(native+0x30)!=old->render_index ||
                rr_u64(slots+(uint64_t)old->render_index*8)!=native) break;
            memcpy(v->render_trs,old->render_trs,sizeof(v->render_trs));
            v->render_depth=old->render_depth;
            v->render_transform=old->render_transform; v->render_native=native;
            v->render_hierarchy=h; v->render_index=old->render_index;
            v->render_view_at=old->render_view_at;
            break;
        }
    }
    if (world != g_world) return;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    memcpy(g_vehicles, g_vehicles_stage, sizeof(VEH_CACHE) * (size_t)count);
    g_nvehicles = count;
    g_vehicle_world = world;
    ++g_vehicle_generation;
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
}

/* ---- Cinemachine output camera ------------------------------------------
 * The rendered picture is produced by the camera that CinemachineBrain pushes
 * during LateUpdate, not by the BattleCameraModel copy that gameplay systems
 * read in Update. Both usually agree, but the model is one update behind the
 * render camera and does not carry the lens (FOV, shift, dutch). Sampling the
 * brain at Present time gives the exact pose and lens of the frame being
 * presented, which is what the overlay has to project against. */
typedef struct {
    int valid;                   /* lens (fov) is usable                   */
    int pose_ok;                 /* pos/rot/basis are usable               */
    float fov;
    float shift_x, shift_y;
    float dutch;
    int gate_fit;
    int sensor_w, sensor_h;
    float corr_pos;              /* |PositionCorrection|, metres              */
    float corr_deg;              /* orientation correction angle, degrees     */
    RR_V3 raw_pos;
    RR_V3 pos, fwd, right, up;
    RR_Q4 rot;
} BRAIN_CAMERA;

static RR_Q4 rr_q_mul(RR_Q4 a, RR_Q4 b) {
    return (RR_Q4){
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w,
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z
    };
}

static RR_Q4 rr_q_z(float deg) {
    const float half = deg * 3.14159265f / 360.0f;
    return (RR_Q4){0.0f, 0.0f, sinf(half), cosf(half)};
}

static void rr_q_basis(RR_Q4 q, RR_V3* right, RR_V3* up, RR_V3* fwd) {
    const float x = q.x, y = q.y, z = q.z, w = q.w;
    if (right) *right = (RR_V3){1.0f - 2.0f*(y*y + z*z), 2.0f*(x*y + w*z), 2.0f*(x*z - w*y)};
    if (up)    *up    = (RR_V3){2.0f*(x*y - w*z), 1.0f - 2.0f*(x*x + z*z), 2.0f*(y*z + w*x)};
    if (fwd)   *fwd   = (RR_V3){2.0f*(x*z + w*y), 2.0f*(y*z - w*x), 1.0f - 2.0f*(x*x + y*y)};
}

/* Read CinemachineBrain.CurrentCameraState. Layout is verified against the
 * 2026-12-01 metadata: managed state starts at brain+0xB0, FinalPosition is
 * RawPosition+PositionCorrection and FinalOrientation is
 * (RawOrientation*OrientationCorrection) with the lens dutch applied.
 *
 * The lens is the part the overlay cannot get anywhere else: BattleCameraModel
 * has no FOV field and the game changes the rendered FOV (hip fire, aiming,
 * vehicle speed) between 55 and 76 degrees. A zero sensor size or a stale
 * gate-fit is normal for a non-physical lens, so those fields are clamped
 * instead of rejecting the whole state; the pose is optional and only used
 * when the camera model is unavailable. */
static int read_brain_camera(BRAIN_CAMERA* out, int* err) {
    if (err) *err = 0;
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    const uint64_t aim = g_aim_updater;
    if (!PL(aim)) { if (err) *err = 1; return 0; }
    if (!PL(g_battle) || rr_u64(aim + RR_OFF_AIM_BATTLE) != g_battle ||
        !class_named(rr_u64(aim), "BattleAimTargetUpdater")) {
        if (err) *err = 2;
        return 0;
    }
    const uint64_t brain = rr_u64(aim + RR_OFF_AIM_BRAIN);
    if (!PL(brain) || !class_named(rr_u64(brain), "CinemachineBrain")) {
        if (err) *err = 3;
        return 0;
    }

    uint8_t st[RR_BRAIN_STATE_SIZE];
    if (!rr_read(brain + RR_BRAIN_STATE, st, sizeof(st))) {
        if (err) *err = 4;
        return 0;
    }

    float fov;
    memcpy(&fov, st + RR_CAM_STATE_LENS_FOV, sizeof(fov));
    if (!isfinite(fov) || fov <= 10.0f || fov >= 170.0f) {
        if (err) *err = 5;
        return 0;
    }
    out->valid = 1;
    out->fov = fov;

    /* Lens detail, diagnostic only. Clamp anything that cannot be a real
     * value; none of it is required for the projection. */
    float dutch, shift[2], sensor[2];
    int gate;
    memcpy(&dutch, st + RR_CAM_STATE_DUTCH, sizeof(dutch));
    memcpy(shift, st + RR_CAM_STATE_LENS_SHIFT, sizeof(shift));
    memcpy(&gate, st + RR_CAM_STATE_LENS_GATE, sizeof(gate));
    memcpy(sensor, st + RR_CAM_STATE_LENS_SENSOR, sizeof(sensor));
    if (!isfinite(dutch) || fabsf(dutch) > 180.0f) dutch = 0.0f;
    if (!isfinite(shift[0]) || fabsf(shift[0]) > 0.75f) shift[0] = 0.0f;
    if (!isfinite(shift[1]) || fabsf(shift[1]) > 0.75f) shift[1] = 0.0f;
    if (gate < 0 || gate > 4) gate = 0;
    if (!isfinite(sensor[0]) || sensor[0] <= 0.0f || sensor[0] > 1000.0f) sensor[0] = 0.0f;
    if (!isfinite(sensor[1]) || sensor[1] <= 0.0f || sensor[1] > 1000.0f) sensor[1] = 0.0f;
    out->dutch = dutch;
    out->shift_x = shift[0];
    out->shift_y = shift[1];
    out->gate_fit = gate;
    out->sensor_w = (int)(sensor[0] + 0.5f);
    out->sensor_h = (int)(sensor[1] + 0.5f);

    /* Pose: optional. A bad layout leaves the lens usable for the model-pose
     * projection instead of throwing away the FOV with it. */
    float pos[3], rot[4], corr[3], rcorr[4];
    memcpy(pos, st + RR_CAM_STATE_POS, sizeof(pos));
    memcpy(rot, st + RR_CAM_STATE_ROT, sizeof(rot));
    memcpy(corr, st + RR_CAM_STATE_CORRECTION, sizeof(corr));
    memcpy(rcorr, st + RR_CAM_STATE_ROT_CORRECTION, sizeof(rcorr));

    const float rq = rot[0]*rot[0] + rot[1]*rot[1] + rot[2]*rot[2] + rot[3]*rot[3];
    const float cq = rcorr[0]*rcorr[0] + rcorr[1]*rcorr[1] + rcorr[2]*rcorr[2] + rcorr[3]*rcorr[3];
    if (!isfinite(rq) || rq < 0.25f || rq > 2.25f) return 1;
    if (!isfinite(pos[0]) || !isfinite(pos[1]) || !isfinite(pos[2]) ||
        fabsf(pos[0]) > 500000.0f || fabsf(pos[1]) > 500000.0f ||
        fabsf(pos[2]) > 500000.0f) return 1;
    if (!isfinite(corr[0]) || !isfinite(corr[1]) || !isfinite(corr[2])) {
        corr[0] = corr[1] = corr[2] = 0.0f;
    }

    RR_Q4 q = rr_q_mul((RR_Q4){rot[0], rot[1], rot[2], rot[3]},
                       (cq >= 0.25f && cq <= 2.25f)
                           ? (RR_Q4){rcorr[0], rcorr[1], rcorr[2], rcorr[3]}
                           : (RR_Q4){0.0f, 0.0f, 0.0f, 1.0f});
    if (fabsf(dutch) > 1e-4f) q = rr_q_mul(q, rr_q_z(dutch));
    const float n = sqrtf(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w);
    if (!isfinite(n) || n < 0.5f || n > 1.5f) return 1;
    q = (RR_Q4){q.x/n, q.y/n, q.z/n, q.w/n};

    out->raw_pos = (RR_V3){pos[0], pos[1], pos[2]};
    out->pos = (RR_V3){pos[0] + corr[0], pos[1] + corr[1], pos[2] + corr[2]};
    out->rot = q;
    rr_q_basis(q, &out->right, &out->up, &out->fwd);
    out->corr_pos = sqrtf(corr[0]*corr[0] + corr[1]*corr[1] + corr[2]*corr[2]);
    const float cw = fabsf(rcorr[3]) > 1.0f ? 1.0f : fabsf(rcorr[3]);
    out->corr_deg = 2.0f * acosf(cw) * 180.0f / 3.14159265f;
    out->pose_ok = 1;
    return 1;
}

/* Last lens the brain reported. If the state read fails for a frame, keep the
 * last real lens instead of snapping every marker to the configured fallback. */
static float g_cam_fov_last = 60.0f;

/* Refresh only the displayed pose just before painting; keep the snapshot's
 * validated lens and leave the aim worker on its coherent snapshot. */
int game_refresh_render_camera(RR_CAMERA* cam) {
    uint64_t model = g_cam_obj, world = g_world;
    uint8_t buf[0x50];
    if (!cam || !cam->valid) return 0;

    /* The brain pose is the fallback for when the camera model is unavailable.
     * The model pose is the projection camera; the brain supplies the lens
     * (the model has no FOV field). */
    if (cam->pose_source == 1) {
        BRAIN_CAMERA b; int err = 0;
        if (!read_brain_camera(&b, &err) || !b.pose_ok) return 0;
        cam->pos = b.pos; cam->rot = b.rot;
        cam->fwd = b.fwd; cam->right = b.right; cam->up = b.up;
        cam->fov = b.fov;
        cam->lens_shift_x = b.shift_x; cam->lens_shift_y = b.shift_y;
        cam->dutch = b.dutch; cam->gate_fit = b.gate_fit;
        cam->sensor_w = b.sensor_w; cam->sensor_h = b.sensor_h;
        cam->brain_err = err;
        cam->model_fov = g_fov;
        cam->fov_source = 1;
        g_cam_fov_last = b.fov;
        return 1;
    }

    if (cam->model_source != model || !PL(model) || !PL(world) ||
        !rr_read(model + RR_OFF_CAM_POS, buf, sizeof(buf))) return 0;
    RR_CAMERA next = *cam;
    memcpy(&next.pos, buf, sizeof(RR_V3));
    memcpy(&next.rot, buf + (RR_OFF_CAM_ROT - RR_OFF_CAM_POS), sizeof(RR_Q4));
    memcpy(&next.fwd, buf + (RR_OFF_CAM_FWD - RR_OFF_CAM_POS), sizeof(RR_V3));
    memcpy(&next.right, buf + (RR_OFF_CAM_RIGHT - RR_OFF_CAM_POS), sizeof(RR_V3));
    memcpy(&next.up, buf + (RR_OFF_CAM_UP - RR_OFF_CAM_POS), sizeof(RR_V3));
    float fl = next.fwd.x*next.fwd.x + next.fwd.y*next.fwd.y + next.fwd.z*next.fwd.z;
    float rl = next.right.x*next.right.x + next.right.y*next.right.y + next.right.z*next.right.z;
    float ul = next.up.x*next.up.x + next.up.y*next.up.y + next.up.z*next.up.z;
    float fr = next.fwd.x*next.right.x + next.fwd.y*next.right.y + next.fwd.z*next.right.z;
    float fu = next.fwd.x*next.up.x + next.fwd.y*next.up.y + next.fwd.z*next.up.z;
    float ru = next.right.x*next.up.x + next.right.y*next.up.y + next.right.z*next.up.z;
    float dx = next.pos.x-cam->pos.x, dy = next.pos.y-cam->pos.y, dz = next.pos.z-cam->pos.z;
    if (!isfinite(next.pos.x) || !isfinite(next.pos.y) || !isfinite(next.pos.z) ||
        !isfinite(fl) || !isfinite(rl) || !isfinite(ul) ||
        fl < .81f || fl > 1.21f || rl < .81f || rl > 1.21f || ul < .81f || ul > 1.21f ||
        fabsf(fr) > .05f || fabsf(fu) > .05f || fabsf(ru) > .05f ||
        model != g_cam_obj || world != g_world) return 0;
    /* A fast vehicle can move the camera well past the old 10 m cap between
     * two paints. Reject only a jump that also breaks the camera/player link;
     * keeping the stale pose is what made distant markers float while
     * driving. */
    if (dx*dx + dy*dy + dz*dz > 2500.0f && camera_near_local(model) != 1) return 0;
    next.pose_source = 0;
    /* The camera model carries no lens metadata; clear the brain-only lens so
     * a snapshot that drops back to the model cannot keep a stale shift. */
    next.lens_shift_x = next.lens_shift_y = 0.0f;
    next.dutch = 0.0f;
    next.gate_fit = 0; next.sensor_w = next.sensor_h = 0;

    /* The rendered FOV changes with aiming and vehicle speed; sample it on the
     * frame that is painted instead of freezing the snapshot value. Only a
     * brain that still describes this rig is trusted, so a dormant menu brain
     * cannot drag the lens away. */
    BRAIN_CAMERA b;
    int err = 0;
    if (read_brain_camera(&b, &err)) {
        int same = 1;
        if (b.pose_ok) {
            float bx = b.pos.x - next.pos.x, by = b.pos.y - next.pos.y, bz = b.pos.z - next.pos.z;
            same = bx*bx + by*by + bz*bz <= 900.0f;
        }
        if (same) {
            next.fov = b.fov;
            next.lens_shift_x = b.shift_x;
            next.lens_shift_y = b.shift_y;
            next.gate_fit = b.gate_fit;
            next.sensor_w = b.sensor_w; next.sensor_h = b.sensor_h;
            next.fov_source = 1;
            g_cam_fov_last = b.fov;
        }
    }
    next.brain_err = err;
    next.model_fov = g_fov;
    *cam = next;
    return 1;
}

/* ---- camera lock --------------------------------------------------------
 * The mouse aim steers through SendInput, so every correction carries the
 * game's input smoothing and the user's sensitivity. The camera lock instead
 * writes the game's own rotation input and applies the final look-at rotation
 * to the Cinemachine camera state in ProcessActiveCamera. That removes the
 * servo lag, the sensitivity estimate and the per-frame overshoot: the view
 * points at the selected joint on the frame it is rendered.
 *
 * The payload runs with rr_set_no_threads(1), so there is no 1 kHz writer.
 * The Present hook feeds the target once per frame; the camera push hook and
 * the synchronous rotation write below carry it into the game before the next
 * shot. install_camera_push() verifies the exact GameAssembly image first, and
 * every caller falls back to the mouse path when the hook is unavailable.
 */
#include "rr_shot_offsets.h"

typedef void (*RR_PUSH_CAMERA)(uint64_t, void*, void*);
typedef void (*RR_SET_ROTATION)(uint64_t, float, float, float, void*);
typedef void (*RR_SET_LOOK)(uint64_t, uint64_t, void*);

static SRWLOCK g_camera_state_lock = SRWLOCK_INIT;
static RR_V3 g_camera_target;
static DWORD g_camera_target_at;
static uint64_t g_camera_target_model;
static uint64_t g_camera_target_id, g_camera_target_world;
static int g_camera_smooth;
/* Zero disables the cap; legit mode passes a finite degrees-per-second value. */
static int g_camera_max_dps;

static uint64_t cl_brain(void) {
    const uint64_t aim = g_aim_updater;
    if (!PL(aim)) return 0;
    const uint64_t brain = rr_u64(aim + RR_OFF_AIM_BRAIN);
    return PL(brain) && class_named(rr_u64(brain), "CinemachineBrain") ? brain : 0;
}

static RR_Q4 camera_look(float yaw, float pitch) {
    const float cy = cosf(yaw * 0.5f), sy = sinf(yaw * 0.5f);
    const float cp = cosf(pitch * 0.5f), sp = sinf(pitch * 0.5f);
    return (RR_Q4){cy*sp, sy*cp, -sy*sp, cy*cp};
}

static RR_Q4 camera_blend(RR_Q4 from, RR_Q4 to, int smooth, DWORD elapsed) {
    if (smooth <= 0) return to;
    const float norm = sqrtf(from.x*from.x + from.y*from.y + from.z*from.z + from.w*from.w);
    if (!(norm > 0.5f && norm < 1.5f)) return to;
    from = (RR_Q4){from.x/norm, from.y/norm, from.z/norm, from.w/norm};
    float dot = from.x*to.x + from.y*to.y + from.z*to.z + from.w*to.w;
    if (dot < 0.0f) {
        to = (RR_Q4){-to.x,-to.y,-to.z,-to.w};
        dot = -dot;
    }
    const float mix = 1.0f - expf(-(float)elapsed / (12.0f + 8.0f*smooth));
    float a = 1.0f - mix, b = mix;
    if (dot < 0.9995f) {
        const float angle = acosf(dot), inverse = 1.0f / sinf(angle);
        a = sinf(a*angle) * inverse;
        b = sinf(b*angle) * inverse;
    }
    RR_Q4 q = {a*from.x+b*to.x, a*from.y+b*to.y, a*from.z+b*to.z, a*from.w+b*to.w};
    const float length = sqrtf(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w);
    return (RR_Q4){q.x/length,q.y/length,q.z/length,q.w/length};
}

/* Bound one rendered step to a plausible angular velocity. The smoothing
 * blend alone still allows an instant 180-degree snap when smooth is 0; the
 * server sees the resulting view delta and can flag it even though the write
 * happens inside the game's own camera code. Slerp toward the goal only as far
 * as the cap allows. */
static RR_Q4 camera_limit_turn(RR_Q4 from, RR_Q4 to, float max_deg) {
    if (!(max_deg > 0.0f)) return to;
    const float fn = sqrtf(from.x*from.x + from.y*from.y + from.z*from.z + from.w*from.w);
    const float tn = sqrtf(to.x*to.x + to.y*to.y + to.z*to.z + to.w*to.w);
    if (!(fn > 0.5f && fn < 1.5f) || !(tn > 0.5f && tn < 1.5f)) return to;
    from = (RR_Q4){from.x/fn, from.y/fn, from.z/fn, from.w/fn};
    to = (RR_Q4){to.x/tn, to.y/tn, to.z/tn, to.w/tn};
    float dot = from.x*to.x + from.y*to.y + from.z*to.z + from.w*to.w;
    if (dot < 0.0f) {
        to = (RR_Q4){-to.x, -to.y, -to.z, -to.w};
        dot = -dot;
    }
    if (dot > 0.999999f) return to;
    const float angle = 2.0f * acosf(fminf(1.0f, dot));
    const float max_rad = max_deg * 3.14159265f / 180.0f;
    if (angle <= max_rad) return to;
    const float s = sinf(angle);
    if (!(fabsf(s) > 1e-6f)) return to;
    const float t = max_rad / angle;
    const float a = sinf((1.0f - t) * angle) / s;
    const float b = sinf(t * angle) / s;
    RR_Q4 q = {a*from.x+b*to.x, a*from.y+b*to.y, a*from.z+b*to.z, a*from.w+b*to.w};
    const float length = sqrtf(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w);
    if (!(length > 1e-6f)) return to;
    return (RR_Q4){q.x/length, q.y/length, q.z/length, q.w/length};
}

static RR_V3 camera_rotate(RR_Q4 q, RR_V3 v) {
    const RR_V3 t = {2*(q.y*v.z-q.z*v.y), 2*(q.z*v.x-q.x*v.z), 2*(q.x*v.y-q.y*v.x)};
    return (RR_V3){v.x+q.w*t.x+q.y*t.z-q.z*t.y,
                   v.y+q.w*t.y+q.z*t.x-q.x*t.z,
                   v.z+q.w*t.z+q.x*t.y-q.y*t.x};
}

/* Push the final camera rotation into the game's own look input, so the shot
 * direction matches the rendered camera rather than lagging behind it. */
static void camera_apply_look(RR_Q4 rotation, uint64_t world) {
    const uint64_t battle = g_battle, model = g_battle_model;
    if (!PL(battle) || rr_u64(battle + RR_OFF_BATTLE_WORLD) != world ||
        !class_named(rr_u64(model), "BattleModel") ||
        rr_u64(model + RR_OFF_BATTLE_ENTITIES) != battle) return;
    const uint64_t input = rr_u64(model + RR_OFF_BATTLE_ROTATION);
    if (!u_is(input, "PlayerRotationInputModel")) return;

    const RR_V3 forward = camera_rotate(rotation, (RR_V3){0,0,1});
    const float yaw = atan2f(forward.x, forward.z);
    const float pitch = -atan2f(forward.y, hypotf(forward.x, forward.z));
    if (!isfinite(yaw) || !isfinite(pitch)) return;

    __try {
        ((RR_SET_ROTATION)(uintptr_t)(g_module + RR_RVA_SET_PLAYER_ROTATION))
            (input, yaw, pitch, 0.0f, NULL);
        const uint64_t battle_input = rr_u64(model + RR_OFF_BATTLE_INPUT);
        if (u_is(battle_input, "BattleInputModel")) {
            const float angles[2] = { yaw, pitch };
            uint64_t packed;
            memcpy(&packed, angles, sizeof packed);  /* System.Numerics.Vector2 by value */
            ((RR_SET_LOOK)(uintptr_t)(g_module + RR_RVA_BATTLE_INPUT_SET_LOOK))
                (battle_input, packed, NULL);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static void camera_push(uint64_t brain, void* state, void* method);

static int patch_scene_call(uint64_t word, unsigned offset, const unsigned char expected[8],
                            uintptr_t callback) {
    const uint64_t site = word+offset;
    unsigned char original[8];
    if (offset > 3 || !rr_read(word, original, sizeof original) ||
        memcmp(original, expected, sizeof original)) return 0;

    SYSTEM_INFO info;
    GetSystemInfo(&info);
    const uint64_t step = info.dwAllocationGranularity;
    const uint64_t aligned = site - site % step;
    unsigned char* relay = NULL;
    for (uint64_t distance = step; distance < 0x40000000 && !relay; distance += step) {
        const uint64_t hint = aligned + distance;
        MEMORY_BASIC_INFORMATION region;
        if (VirtualQuery((void*)(uintptr_t)hint, &region, sizeof region) && region.State == MEM_FREE)
            relay = VirtualAlloc((void*)(uintptr_t)hint, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!relay) return 0;
    unsigned char jump[14] = { 0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(jump + 6, &callback, sizeof callback);
    memcpy(relay, jump, sizeof jump);
    DWORD old;
    if (!VirtualProtect(relay, 4096, PAGE_EXECUTE_READ, &old) ||
        !FlushInstructionCache(GetCurrentProcess(), relay, sizeof jump)) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }

    const int32_t displacement = (int32_t)((int64_t)(uintptr_t)relay - (int64_t)(site + 5));
    memcpy(original + offset + 1, &displacement, sizeof displacement);
    LONG64 replacement, previous;
    memcpy(&replacement, original, sizeof replacement);
    memcpy(&previous, expected, sizeof previous);
    if (!VirtualProtect((void*)(uintptr_t)word, sizeof replacement, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    const LONG64 actual = InterlockedCompareExchange64((volatile LONG64*)(uintptr_t)word,
                                                       replacement, previous);
    FlushInstructionCache(GetCurrentProcess(), (const void*)(uintptr_t)word, sizeof replacement);
    DWORD unused;
    VirtualProtect((void*)(uintptr_t)word, sizeof replacement, old, &unused);
    if (actual != previous) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    return 1;
}

static int unity_scene_build(uint64_t* module) {
    uint32_t size = 0;
    if (!rr_module("GameAssembly.dll", module, &size) || *module != g_module) {
        dlog("camera: GameAssembly not resolved (base=0x%llX want=0x%llX)",
             (unsigned long long)(module ? *module : 0), (unsigned long long)g_module);
        return 0;
    }
    const uint32_t pe_header = (uint32_t)rr_i32(*module + 0x3C);
    const uint32_t stamp = (pe_header >= 0x40 && pe_header <= 0x1000)
        ? (uint32_t)rr_i32(*module + pe_header + 8) : 0;
    if (size != RR_CAM_BUILD_SIZE || stamp != RR_CAM_BUILD_TIMESTAMP) {
        dlog("camera: image mismatch size=0x%X (want 0x%X) stamp=0x%X (want 0x%X)",
             size, RR_CAM_BUILD_SIZE, stamp, RR_CAM_BUILD_TIMESTAMP);
        return 0;
    }
    return 1;
}

/* One patch attempt, then a five second backoff. A failed attempt must not
 * turn every aim frame into another VirtualProtect pass. */
static volatile LONG g_camera_hook_state;   /* 0 untried, 1 installed, -1 failed */
static DWORD g_camera_hook_failed_at;
static volatile DWORD g_camera_applied_at;  /* last push that carried our rotation */

/* Patching GameAssembly .text is opt-in. The exact-image check makes the
 * relocations reliable, but a modified code section is also the loudest trace
 * an internal image can leave, and neither ESP nor the mouse aim path needs
 * one. Off until the config asks for it. */
static int g_code_patches_allowed;
void game_allow_code_patches(int on) { g_code_patches_allowed = on ? 1 : 0; }

int game_cam_hook_state(void) {
    const LONG state = InterlockedCompareExchange(&g_camera_hook_state, 0, 0);
    return state > 0 && g_camera_applied_at ? 2 : (int)state;
}

static int install_camera_push(void) {
    if (!g_code_patches_allowed) return 0;
    const LONG current = InterlockedCompareExchange(&g_camera_hook_state, 0, 0);
    if (current > 0) return 1;
    if (current < 0 && GetTickCount() - g_camera_hook_failed_at < 5000) return 0;
    uint64_t module;
    if (!unity_scene_build(&module)) {
        g_camera_hook_failed_at = GetTickCount();
        InterlockedExchange(&g_camera_hook_state, -1);
        dlog("camera: GameAssembly image does not match the camera-hook build");
        return 0;
    }
    static const unsigned char expected[] = {0xE8,0x83,0,0,0,0x48,0x8D,0x8F};
    const int ok = patch_scene_call(module + RR_RVA_BRAIN_PUSH_CALL, 0, expected,
                                    (uintptr_t)camera_push);
    if (ok) {
        InterlockedExchange(&g_camera_hook_state, 1);
        dlog("camera: push hook installed");
    } else {
        g_camera_hook_failed_at = GetTickCount();
        InterlockedExchange(&g_camera_hook_state, -1);
        dlog("camera: push call did not match; mouse aim stays active");
    }
    return ok;
}

static void camera_push(uint64_t brain, void* state, void* method) {
    RR_PUSH_CAMERA push = (RR_PUSH_CAMERA)(uintptr_t)(g_module + RR_RVA_BRAIN_PUSH_STATE);
    const uint64_t world = g_world, model = g_cam_obj;
    const uint64_t active_brain = cl_brain();
    if (!state || !PL(world) || !PL(model) || (active_brain && active_brain != brain)) {
        push(brain, state, method);
        return;
    }

    unsigned char adjusted[RR_CAM_STATE_SIZE];
    memcpy(adjusted, state, sizeof adjusted);
    RR_V3 pos, correction;
    RR_Q4 rotation;
    memcpy(&pos, adjusted + RR_CAM_STATE_POS, sizeof pos);
    memcpy(&correction, adjusted + RR_CAM_STATE_CORRECTION, sizeof correction);
    memcpy(&rotation, adjusted + RR_CAM_STATE_ROT, sizeof rotation);
    pos.x += correction.x; pos.y += correction.y; pos.z += correction.z;

    RR_V3 model_pos;
    const int pose_matches = rr_read(model + RR_OFF_CAM_POS, &model_pos, sizeof model_pos) &&
        hypotf(hypotf(pos.x-model_pos.x, pos.y-model_pos.y), pos.z-model_pos.z) < 8.0f;

    const DWORD now = GetTickCount();
    AcquireSRWLockShared(&g_camera_state_lock);
    const uint64_t target_id = g_camera_target_id;
    const RR_V3 target = g_camera_target;
    const int smooth = g_camera_smooth;
    const int max_dps = g_camera_max_dps;
    const int locked = target_id && g_camera_target_model == model &&
                       g_camera_target_world == world &&
                       now - g_camera_target_at <= 100;
    ReleaseSRWLockShared(&g_camera_state_lock);

    unsigned blend_hint;
    memcpy(&blend_hint, adjusted + RR_CAM_STATE_BLEND_HINT, sizeof blend_hint);
    int changed = 0, aimed = 0;
    static uint64_t previous_brain, previous_world, previous_model, previous_target;
    static DWORD previous_at;
    static RR_Q4 previous_rotation;
    if (locked && pose_matches && !(blend_hint & 3u)) {
        const float dx = target.x-pos.x, dy = target.y-pos.y, dz = target.z-pos.z;
        const float horizontal = hypotf(dx, dz);
        if (isfinite(horizontal) && isfinite(dy) && horizontal > 0.01f) {
            const RR_Q4 goal = camera_look(atan2f(dx, dz), -atan2f(dy, horizontal));
            const DWORD elapsed = now - previous_at;
            const int continuous = target_id == previous_target && brain == previous_brain &&
                                   model == previous_model && world == previous_world &&
                                   elapsed <= 100;
            const RR_Q4 base = continuous ? previous_rotation : rotation;
            rotation = camera_blend(base, goal, smooth, continuous ? elapsed : 8);
            if (max_dps > 0) {
                /* Cap the step from the rotation that was actually rendered,
                 * not from the freshly blended value. A long frame (a stall,
                 * an alt-tab) is clamped so it cannot become a giant jump. */
                float dt = continuous ? (float)elapsed : 8.0f;
                if (dt > 33.0f) dt = 33.0f;
                rotation = camera_limit_turn(base, rotation,
                                             (float)max_dps * dt * 0.001f);
            }
            const RR_Q4 rotation_correction = {0,0,0,1};
            memcpy(adjusted + RR_CAM_STATE_ROT, &rotation, sizeof rotation);
            memcpy(adjusted + RR_CAM_STATE_ROT_CORRECTION, &rotation_correction,
                   sizeof rotation_correction);
            const float dutch = 0.0f;
            memcpy(adjusted + RR_CAM_STATE_DUTCH, &dutch, sizeof dutch);
            changed = 1;
            aimed = 1;
        }
    }
    previous_target = aimed ? target_id : 0;
    previous_model = model;
    previous_world = world;
    previous_brain = brain;
    previous_at = now;
    previous_rotation = rotation;
    if (aimed) {
        g_camera_applied_at = now;
        camera_apply_look(rotation, world);
    }
    push(brain, changed ? adjusted : state, method);
}

int game_cam_track(const RR_CAMERA* cam, uint64_t target_id, RR_V3 target,
                   int smooth, int max_dps) {
    if (!cam || !cam->valid || !cam->model_source || cam->model_source != g_cam_obj ||
        !isfinite(target.x) || !isfinite(target.y) || !isfinite(target.z) ||
        !install_camera_push()) return 0;
    AcquireSRWLockExclusive(&g_camera_state_lock);
    g_camera_target = target;
    g_camera_target_id = target_id;
    g_camera_target_world = g_world;
    g_camera_smooth = smooth < 0 ? 0 : (smooth > 20 ? 20 : smooth);
    g_camera_max_dps = max_dps < 0 ? 0 : max_dps;
    g_camera_target_model = cam->model_source;
    g_camera_target_at = GetTickCount();
    ReleaseSRWLockExclusive(&g_camera_state_lock);
    return 1;
}

void game_cam_clear(void) {
    AcquireSRWLockExclusive(&g_camera_state_lock);
    g_camera_target_model = 0;
    g_camera_target_id = 0;
    g_camera_target_at = 0;
    g_camera_max_dps = 0;
    ReleaseSRWLockExclusive(&g_camera_state_lock);
}

/* ---- silent-aim shot hook ------------------------------------------------
 * One call inside PlayerShotsUpdater.Update feeds the direction field of the
 * outgoing shot packet. Only its 32-bit displacement is replaced, so the
 * opcode and the next instruction stay intact and the write is a single
 * aligned InterlockedCompareExchange. A shot already executing the call sees
 * either the original getter or the relay; there is no torn instruction.
 */
typedef void* (__fastcall *RR_SHOT_GET_DIRECTION)(void* out, void* self);
typedef void* (__fastcall *RR_SHOT_GET_POSITION)(void* out, void* self);

static volatile LONG g_silent_hook_state;   /* 0 untried, 1 installed, -1 failed */
static DWORD g_silent_hook_failed_at;
static volatile DWORD g_silent_applied_at;
/* Relay pages, remembered so a retry after a partial failure does not mistake
 * an already-patched call for an image mismatch. */
static uintptr_t g_silent_relay_shot, g_silent_relay_snapshot, g_silent_relay_force;

int game_silent_hook_state(void) {
    const LONG state = InterlockedCompareExchange(&g_silent_hook_state, 0, 0);
    return state > 0 && g_silent_applied_at ? 2 : (int)state;
}

/* Free page within the rel32 reach of the call site, holding an absolute
 * jump to the callback. The payload never unloads, so a relay is permanent. */
static unsigned char* silent_relay(uint64_t site, uintptr_t callback) {
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    const uint64_t step = info.dwAllocationGranularity;
    const uint64_t aligned = site - site % step;
    unsigned char* relay = NULL;
    for (uint64_t distance = step; distance < 0x40000000 && !relay; distance += step) {
        const uint64_t hint = aligned + distance;
        MEMORY_BASIC_INFORMATION region;
        if (VirtualQuery((void*)(uintptr_t)hint, &region, sizeof region) &&
            region.State == MEM_FREE)
            relay = VirtualAlloc((void*)(uintptr_t)hint, 4096,
                                 MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!relay) return NULL;

    unsigned char jump[14] = { 0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    memcpy(jump + 6, &callback, sizeof callback);
    memcpy(relay, jump, sizeof jump);
    DWORD old;
    if (!VirtualProtect(relay, 4096, PAGE_EXECUTE_READ, &old) ||
        !FlushInstructionCache(GetCurrentProcess(), relay, sizeof jump)) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return NULL;
    }
    return relay;
}

/* Replace one direct call's target. The displacement is 4-byte aligned at
 * site+1 on this build (0xC5A590), so the exchange is atomic; a site that
 * does not satisfy that is rejected rather than patched non-atomically. */
static int silent_patch_call(uint64_t site, uint64_t expected_target,
                             uintptr_t callback, uintptr_t* relay_out) {
    if ((site & 3u) != 3u) return 0;   /* site+1 must be 4-byte aligned */
    unsigned char bytes[5];
    if (!rr_read(site, bytes, sizeof bytes) || bytes[0] != 0xE8) return 0;
    int32_t rel;
    memcpy(&rel, bytes + 1, sizeof rel);
    if ((uint64_t)((int64_t)(site + 5) + rel) != expected_target) return 0;

    unsigned char* relay = silent_relay(site, callback);
    if (!relay) return 0;
    const int64_t delta = (int64_t)(uintptr_t)relay - (int64_t)(site + 5);
    if (delta < -0x80000000LL || delta > 0x7FFFFFFFLL) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    const int32_t displacement = (int32_t)delta;
    LONG replacement;
    memcpy(&replacement, &displacement, sizeof replacement);

    DWORD old, unused;
    if (!VirtualProtect((void*)(uintptr_t)(site + 1), sizeof replacement,
                        PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    const LONG previous = InterlockedCompareExchange(
        (volatile LONG*)(uintptr_t)(site + 1), replacement, (LONG)rel);
    VirtualProtect((void*)(uintptr_t)(site + 1), sizeof replacement, old, &unused);
    FlushInstructionCache(GetCurrentProcess(), (const void*)(uintptr_t)site, 5);

    if (previous == (LONG)rel || previous == replacement) {
        /* Either our write landed or the site already carried this exact
         * displacement; both leave the call pointing at the relay. */
        if (relay_out) *relay_out = (uintptr_t)relay;
        return 1;
    }
    /* Someone else changed the call between the check and the exchange. Our
     * write did not land; drop the relay and leave their target alone. */
    VirtualFree(relay, 0, MEM_RELEASE);
    return 0;
}

/* Replace a 5-byte call whose displacement is not 4-byte aligned. Every other
 * thread in the process is suspended while the five bytes are copied, so no
 * thread can fetch a half-written instruction. Thread ids are collected before
 * the first suspension: the snapshot API may allocate, and a suspended thread
 * could be holding the process heap lock. */
static int silent_patch_call_suspended(uint64_t site, uint64_t expected_target,
                                       uintptr_t callback, uintptr_t* relay_out) {
    unsigned char bytes[5];
    if (!rr_read(site, bytes, sizeof bytes) || bytes[0] != 0xE8) return 0;
    int32_t rel;
    memcpy(&rel, bytes + 1, sizeof rel);
    if ((uint64_t)((int64_t)(site + 5) + rel) != expected_target) return 0;

    unsigned char* relay = silent_relay(site, callback);
    if (!relay) return 0;
    const int64_t delta = (int64_t)(uintptr_t)relay - (int64_t)(site + 5);
    if (delta < -0x80000000LL || delta > 0x7FFFFFFFLL) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    unsigned char patch[5] = { 0xE8, 0, 0, 0, 0 };
    const int32_t displacement = (int32_t)delta;
    memcpy(patch + 1, &displacement, sizeof displacement);

    DWORD tids[1024];
    int count = 0, overflow = 0;
    const HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    {
        const DWORD pid = GetCurrentProcessId(), self = GetCurrentThreadId();
        THREADENTRY32 te;
        te.dwSize = sizeof te;
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid || te.th32ThreadID == self) continue;
                if (count >= (int)(sizeof tids / sizeof tids[0])) { overflow = 1; break; }
                tids[count++] = te.th32ThreadID;
            } while (Thread32Next(snap, &te));
        }
    }
    CloseHandle(snap);
    if (overflow) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }

    HANDLE threads[1024];
    int suspended = 0;
    for (int i = 0; i < count; ++i) {
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tids[i]);
        if (!h) continue;
        if (SuspendThread(h) == (DWORD)-1) { CloseHandle(h); continue; }
        threads[suspended++] = h;
    }

    int ok = 0;
    DWORD old, unused;
    if (VirtualProtect((void*)(uintptr_t)site, sizeof patch,
                       PAGE_EXECUTE_READWRITE, &old)) {
        memcpy((void*)(uintptr_t)site, patch, sizeof patch);
        FlushInstructionCache(GetCurrentProcess(), (const void*)(uintptr_t)site,
                              sizeof patch);
        VirtualProtect((void*)(uintptr_t)site, sizeof patch, old, &unused);
        ok = 1;
    }
    while (suspended > 0) {
        HANDLE h = threads[--suspended];
        ResumeThread(h);
        CloseHandle(h);
    }
    if (!ok) {
        VirtualFree(relay, 0, MEM_RELEASE);
        return 0;
    }
    if (relay_out) *relay_out = (uintptr_t)relay;
    return 1;
}

/* Called by the game in place of ShotArgsModel.get_Direction. The original
 * copies its Vector3 into the caller's sret buffer and returns that pointer,
 * so writing the buffer and returning it keeps the ABI exact even if a build
 * returns a different pointer. */
static void* __fastcall silent_shot_direction(void* out, void* self) {
    RR_SHOT_GET_DIRECTION original =
        (RR_SHOT_GET_DIRECTION)(uintptr_t)(g_module + RR_RVA_SHOT_GET_DIRECTION);
    RR_SHOT_GET_POSITION position =
        (RR_SHOT_GET_POSITION)(uintptr_t)(g_module + RR_RVA_SHOT_GET_POSITION);
    if (!out || !self) return out;

    original(out, self);

    float origin[3] = {0.0f, 0.0f, 0.0f};
    float dir[3];
    void* got = position(origin, self);
    if (!got) return out;
    memcpy(origin, got, sizeof origin);
    if (rr_silent_direction(origin, dir)) {
        memcpy(out, dir, sizeof dir);
        g_silent_applied_at = GetTickCount();
    }
    return out;
}

/* The server does not read the local predicted shot: it reads the input record
 * that TryGetInputData returns. Two updaters call it, one for the regular
 * snapshot and one for the force-send path. The relay calls the original and
 * rewrites only a record that carries a shot (IsShotInput), so movement and
 * look ticks are untouched. */
typedef unsigned char (__fastcall *RR_INPUT_TRY_GET)(void* self, int64_t ts, void* out);

static unsigned char __fastcall silent_input_snapshot(void* self, int64_t ts, void* out) {
    RR_INPUT_TRY_GET original =
        (RR_INPUT_TRY_GET)(uintptr_t)(g_module + RR_RVA_INPUT_TRY_GET);
    const unsigned char has = original(self, ts, out);
    if (has && out && rr_silent_patch_snapshot(out))
        g_silent_applied_at = GetTickCount();
    return has;
}

/* True when the 5-byte call already points at one of our relays. Install is
 * retried after a partial failure, so a site that succeeded must not be
 * mistaken for an image mismatch on the next attempt. */
static int silent_call_targets(uint64_t site, uintptr_t callback) {
    unsigned char bytes[5];
    if (!rr_read(site, bytes, sizeof bytes) || bytes[0] != 0xE8) return 0;
    int32_t rel;
    memcpy(&rel, bytes + 1, sizeof rel);
    return (uint64_t)((int64_t)(site + 5) + rel) == (uint64_t)callback;
}

int game_silent_hook_install(void) {
    if (!g_code_patches_allowed) return 0;
    const LONG current = InterlockedCompareExchange(&g_silent_hook_state, 0, 0);
    if (current > 0) return 1;
    if (current < 0 && GetTickCount() - g_silent_hook_failed_at < 5000) return 0;

    uint64_t module;
    if (!unity_scene_build(&module)) {
        g_silent_hook_failed_at = GetTickCount();
        InterlockedExchange(&g_silent_hook_state, -1);
        dlog("silent: GameAssembly image does not match the shot-hook build");
        return 0;
    }
    if (!(g_silent_relay_shot &&
          silent_call_targets(module + RR_RVA_SHOT_DIR_CALL, g_silent_relay_shot)) &&
        !silent_patch_call(module + RR_RVA_SHOT_DIR_CALL,
                           module + RR_RVA_SHOT_GET_DIRECTION,
                           (uintptr_t)silent_shot_direction,
                           &g_silent_relay_shot)) {
        g_silent_hook_failed_at = GetTickCount();
        InterlockedExchange(&g_silent_hook_state, -1);
        dlog("silent: shot call did not match; silent aim stays off");
        return 0;
    }
    /* The local prediction now points at the target. The same pair is written
     * into the two authoritative input records; without these the server still
     * resolves damage from the real view. */
    if ((!(g_silent_relay_snapshot &&
           silent_call_targets(module + RR_RVA_INPUT_CALL_SNAPSHOT,
                               g_silent_relay_snapshot)) &&
         !silent_patch_call_suspended(module + RR_RVA_INPUT_CALL_SNAPSHOT,
                                      module + RR_RVA_INPUT_TRY_GET,
                                      (uintptr_t)silent_input_snapshot,
                                      &g_silent_relay_snapshot)) ||
        (!(g_silent_relay_force &&
           silent_call_targets(module + RR_RVA_INPUT_CALL_FORCE,
                               g_silent_relay_force)) &&
         !silent_patch_call_suspended(module + RR_RVA_INPUT_CALL_FORCE,
                                      module + RR_RVA_INPUT_TRY_GET,
                                      (uintptr_t)silent_input_snapshot,
                                      &g_silent_relay_force))) {
        g_silent_hook_failed_at = GetTickCount();
        InterlockedExchange(&g_silent_hook_state, -1);
        dlog("silent: input snapshot call did not match; server shots stay untouched");
        return 0;
    }
    InterlockedExchange(&g_silent_hook_state, 1);
    dlog("silent: shot direction and input snapshot hooks installed");
    return 1;
}

/* Init. */

/* VAD discovery. */
/* Rebuild the region list from the target process before discovery.
 * Committed regions can be freed or reused during a session, so saved ranges
 * are search hints rather than proof that an address remains readable.
 */


static int list_regions(RR_HEAP* out, int max, uint64_t min_bytes) {
    uint64_t a = 0x10000ULL, hi = 0x7FFFFFFFFFFFULL;
    int n = 0;
    while (a < hi && n < max) {
        RR_REGION r;
        if (!rr_query_region(a, &r)) { a += 0x10000; continue; }
        if (r.size == 0) break;
        if (r.state == 0x1000 && r.size >= min_bytes && (r.protect & 0xEE)) {
            out[n].base = r.base;
            out[n].size = r.size;
            n++;
        }
        uint64_t next = r.base + r.size;
        if (next <= a) break;
        a = next;
    }
    return n;
}

static void find_heap_regions(void) {
    g_nregions = list_regions(g_regions, RR_MAX_REGIONS, 1ULL << 12);
    g_nheap = 0;
    for (int k = 0; k < g_nregions && g_nheap < RR_MAX_HEAP; k++)
        g_heap[g_nheap++] = g_regions[k];
}

/* Parallel pattern scan inside one region (metadata strings). */
typedef struct {
    uint64_t lo, hi;
    const uint8_t* pat;
    int plen;
    volatile LONG found;
    uint64_t addr;
} PAT_CTX;

static DWORD WINAPI pat_thread(LPVOID p) {
    PAT_CTX* c = (PAT_CTX*)p;
    uint8_t buf[0x10000 + 128];
    for (uint64_t a = c->lo; a < c->hi; a += 0x10000) {
        if (InterlockedCompareExchange(&c->found, 0, 0)) return 0;
        size_t n = (size_t)((c->hi - a) < 0x10000 ? (c->hi - a) : 0x10000);
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + (size_t)c->plen <= n; i++) {
            if (memcmp(buf + i, c->pat, (size_t)c->plen) != 0) continue;
            c->addr = a + i;
            InterlockedExchange(&c->found, 1);
            return 0;
        }
    }
    return 0;
}

static uint64_t scan_pattern(uint64_t base, uint64_t size, const uint8_t* pat, int plen) {
    if (size < (uint64_t)plen) return 0;
    PAT_CTX c[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    uint64_t span = size / SCAN_THREADS;
    if (span < 0x10000) span = 0x10000;
    for (int i = 0; i < SCAN_THREADS; i++) {
        c[i].lo = base + span * (uint64_t)i;
        c[i].hi = (i == SCAN_THREADS - 1) ? base + size : base + span * (uint64_t)(i + 1);
        c[i].pat = pat;
        c[i].plen = plen;
        c[i].found = 0;
        c[i].addr = 0;
        th[i] = rr_spawn(pat_thread, &c[i]);
    }
    if (!g_no_threads) WaitForMultipleObjects(SCAN_THREADS, th, TRUE, INFINITE);
    uint64_t hit = 0;
    for (int i = 0; i < SCAN_THREADS; i++) { CloseHandle(th[i]); if (c[i].found) hit = c[i].addr; }
    return hit;
}

/* Resolve an Il2CppClass without any cached address: scan the committed
 * regions for the class name string, then look for the class struct that
 * points at it. */
/* Class resolution. */
/* Resolve a class in three stages: collect name strings, collect candidate
 * class structures that reference them, then seek a plausible live instance.
 * These checks reduce false matches in metadata that repeats the same name.
 */

#define MAX_HITS 64
#define MAX_CANDS 16

static uint64_t g_hits[MAX_HITS];
static volatile LONG g_nhits;
static uint64_t g_cands[MAX_CANDS];
static int g_ncands;

/* Collect every occurrence of the name inside one region (parallel). */
typedef struct {
    uint64_t lo, hi;
    const uint8_t* pat;
    int plen;
} HIT_CTX;

/* A cold scan can cover several gigabytes. Bound one attempt so the read thread
 * is never blocked for the whole sweep: the scan returns with whatever hits it
 * has and the next attempt resumes at the saved region, walking the process
 * across several short passes instead of one long one. */
static volatile LONG g_hit_stop;
static volatile LONG g_hit_cursor;
#define HIT_SCAN_BUDGET_MS 2000

static DWORD WINAPI hit_thread(LPVOID p) {
    HIT_CTX* c = (HIT_CTX*)p;
    uint8_t buf[0x10000 + 128];
    for (uint64_t a = c->lo; a < c->hi; a += 0x10000) {
        if (InterlockedCompareExchange(&g_hit_stop, 0, 0)) return 0;
        size_t n = (size_t)((c->hi - a) < 0x10000 ? (c->hi - a) : 0x10000);
        if (!rr_read(a, buf, n)) continue;
        for (size_t i = 0; i + (size_t)c->plen <= n; i++) {
            if (memcmp(buf + i, c->pat, (size_t)c->plen) != 0) continue;
            LONG k = InterlockedIncrement(&g_nhits) - 1;
            if (k < MAX_HITS) g_hits[k] = a + i;
        }
    }
    return 0;
}

/* Scan the process in small slices so every attempt finishes inside the
 * budget. A cursor walks the slice list across attempts, so partial scans do
 * not lose coverage: a slice is either completed or retried on a later pass. */
typedef struct { uint64_t base, size; } HIT_SLICE;
#define HIT_SLICE_BYTES 0x2000000ULL    /* 32 MB */
#define HIT_MAX_SLICES  2048

static HIT_SLICE g_hit_slices[HIT_MAX_SLICES];
static int       g_hit_slice_count;

static void hit_build_slices(void) {
    g_hit_slice_count = 0;
    for (int r = 0; r < g_nregions && g_hit_slice_count < HIT_MAX_SLICES; r++) {
        if (g_regions[r].size < (1ULL << 20)) continue;
        uint64_t base = g_regions[r].base, size = g_regions[r].size;
        for (uint64_t off = 0; off < size && g_hit_slice_count < HIT_MAX_SLICES; off += HIT_SLICE_BYTES) {
            uint64_t len = size - off;
            if (len > HIT_SLICE_BYTES) len = HIT_SLICE_BYTES;
            g_hit_slices[g_hit_slice_count].base = base + off;
            g_hit_slices[g_hit_slice_count].size = len;
            g_hit_slice_count++;
        }
    }
}

/* Metadata name strings are clustered: once one class name is found, the other
 * class names are usually within the same few slices. Remember that window and
 * search it before walking the rest of the process. */
static volatile LONG64 g_hit_hint_lo;
static volatile LONG64 g_hit_hint_hi;
static volatile LONG  g_hit_hint_strikes;

static int hit_scan_slice(int s, const uint8_t* pat, int len, DWORD deadline) {
    if ((DWORD)GetTickCount() > deadline) {
        InterlockedExchange(&g_hit_stop, 1);
        return 0;
    }
    uint64_t base = g_hit_slices[s].base, size = g_hit_slices[s].size;
    HIT_CTX c[SCAN_THREADS];
    HANDLE th[SCAN_THREADS];
    uint64_t span = size / SCAN_THREADS;
    if (span < 0x10000) span = 0x10000;
    for (int i = 0; i < SCAN_THREADS; i++) {
        c[i].lo = base + span * (uint64_t)i;
        c[i].hi = (i == SCAN_THREADS - 1) ? base + size : base + span * (uint64_t)(i + 1);
        c[i].pat = pat;
        c[i].plen = len;
        th[i] = rr_spawn(hit_thread, &c[i]);
    }
    if (!g_no_threads) {
        WaitForMultipleObjects(SCAN_THREADS, th, TRUE, INFINITE);
        for (int i = 0; i < SCAN_THREADS; i++) CloseHandle(th[i]);
    }
    return 1;
}

static void collect_hits_clear_hint(void) {
    InterlockedExchange64(&g_hit_hint_lo, 0);
    InterlockedExchange64(&g_hit_hint_hi, 0);
    InterlockedExchange(&g_hit_hint_strikes, 0);
}

static void collect_hits_reset(void) {
    InterlockedExchange(&g_hit_cursor, 0);
    collect_hits_clear_hint();
}

static void collect_hits(const char* name) {
    uint8_t pat[96];
    size_t len = strlen(name);
    if (len >= sizeof(pat)) return;
    memcpy(pat, name, len);
    g_nhits = 0;
    InterlockedExchange(&g_hit_stop, 0);
    hit_build_slices();
    if (g_hit_slice_count <= 0) return;
    DWORD deadline = GetTickCount() + HIT_SCAN_BUDGET_MS;

    uint64_t hlo = (uint64_t)InterlockedCompareExchange64(&g_hit_hint_lo, 0, 0);
    uint64_t hhi = (uint64_t)InterlockedCompareExchange64(&g_hit_hint_hi, 0, 0);
    if (hlo && hhi > hlo) {
        int interrupted = 0;
        for (int s = 0; s < g_hit_slice_count; s++) {
            uint64_t b = g_hit_slices[s].base, e = b + g_hit_slices[s].size;
            if (e <= hlo || b >= hhi) continue;
            if (!hit_scan_slice(s, pat, (int)len, deadline)) { interrupted = 1; break; }
            if (g_nhits) break;
        }
        if (g_nhits) {
            InterlockedExchange(&g_hit_hint_strikes, 0);
        } else if (!interrupted) {
            /* The window is exhausted without a hit: it is not this cluster. */
            InterlockedExchange64(&g_hit_hint_lo, 0);
            InterlockedExchange64(&g_hit_hint_hi, 0);
        } else if (InterlockedIncrement(&g_hit_hint_strikes) >= 3) {
            /* Repeatedly budget-expired inside the window: drop it so the
             * cursor sweep can make progress. */
            InterlockedExchange64(&g_hit_hint_lo, 0);
            InterlockedExchange64(&g_hit_hint_hi, 0);
            InterlockedExchange(&g_hit_hint_strikes, 0);
            InterlockedExchange(&g_hit_stop, 0);
        }
    }

    if (!g_nhits) {
        int start = (int)((DWORD)InterlockedCompareExchange(&g_hit_cursor, 0, 0)
                          % (DWORD)g_hit_slice_count);
        for (int k = 0; k < g_hit_slice_count; k++) {
            int s = (start + k) % g_hit_slice_count;
            if (!hit_scan_slice(s, pat, (int)len, deadline)) break;
            InterlockedExchange(&g_hit_cursor, (LONG)((s + 1) % g_hit_slice_count));
            if (g_nhits >= MAX_HITS) break;
        }
    }

    if (g_nhits) {
        uint64_t lo = g_hits[0] > 0x4000000ULL ? g_hits[0] - 0x4000000ULL : 0;
        InterlockedExchange64(&g_hit_hint_lo, (LONG64)lo);
        InterlockedExchange64(&g_hit_hint_hi, (LONG64)(g_hits[0] + 0x4000000ULL));
        InterlockedExchange(&g_hit_hint_strikes, 0);
    }
}

static int is_hit(uint64_t v) {
    LONG n = g_nhits < MAX_HITS ? g_nhits : MAX_HITS;
    for (LONG i = 0; i < n; i++) if (g_hits[i] == v) return 1;
    return 0;
}

static void add_cand(uint64_t k) {
    for (int i = 0; i < g_ncands; i++) if (g_cands[i] == k) return;
    if (g_ncands < MAX_CANDS) g_cands[g_ncands++] = k;
}

/* One pass over the committed regions: any qword matching a name occurrence is
 * a potential Il2CppClass.name pointer. */
static void collect_candidates(const char* name) {
    g_ncands = 0;
    static uint8_t buf[0x10000];
    for (int r = 0; r < g_nregions && g_ncands < MAX_CANDS; r++) {
        uint64_t lo = g_regions[r].base, hi = lo + g_regions[r].size;
        if (g_regions[r].size < 0x1000) continue;
        for (uint64_t a = lo; a < hi; a += sizeof(buf)) {
            size_t sz = (size_t)((hi - a) < sizeof(buf) ? (hi - a) : sizeof(buf));
            if (!rr_read(a, buf, sz)) continue;
            for (size_t i = 0; i + 8 <= sz; i += 8) {
                uint64_t v;
                memcpy(&v, buf + i, 8);
                if (!is_hit(v)) continue;
                uint64_t k = a + i - 0x10;
                if (class_named(k, name)) add_cand(k);
            }
        }
    }
}

/* Accept candidates with a matching class word, a readable transform
 * pointer and finite coordinates. These are plausibility checks.
 */
static int probe_class(uint64_t klass) {
    /* Metadata-only validation: the class name plus its field table identify a
     * character model. Probing by sweeping the whole address space for an
     * instance cost ~15 s per class on a cold process. */
    char nm[128] = {0};
    u_class_name(klass, nm, sizeof(nm));
    int name_ok = _stricmp(nm, "BattleCharacterModel") == 0;
    int f1 = class_has_field(klass, "Transform");
    int f2 = class_has_field(klass, "SkeletonModel");
    if (!(name_ok && (f1 || f2))) {
        uint64_t fp = rr_u64(klass + 0x80);
        char n0[48] = {0}, n1[48] = {0}, n2[48] = {0}, n3[48] = {0};
        if (PL(fp)) {
            rr_cstr(rr_u64(fp + 0x00), n0, sizeof(n0));
            rr_cstr(rr_u64(fp + 0x20), n1, sizeof(n1));
            rr_cstr(rr_u64(fp + 0x40), n2, sizeof(n2));
            rr_cstr(rr_u64(fp + 0x60), n3, sizeof(n3));
        }
        dlog("probe_class reject 0x%llX name='%s' fields=0x%llX count=%d T=%d S=%d ['%s' '%s' '%s' '%s']",
             (unsigned long long)klass, nm, (unsigned long long)fp,
             (int)(rr_u32(klass + 0x120) & 0xFFFFu), f1, f2, n0, n1, n2, n3);
        return 0;
    }
    return 1;
}

/* Camera classes cannot be validated with the character probe: their fields are
 * floats, not a transform pointer. Probe with camera_validate instead. */
static int probe_camera_class(uint64_t klass) {
    static uint8_t buf[0x10000];
    (void)buf;
    /* Same rationale as probe_class: validate from metadata, not by scanning
     * for a live camera instance. */
    if (!class_named(klass, "BattleCameraModel")) return 0;
    return class_has_field(klass, "Position") || class_has_field(klass, "Forward");
}

static uint64_t resolve_camera_class(const char* name) {
    collect_hits(name);
    if (!g_nhits) return 0;
    collect_candidates(name);
    for (int i = 0; i < g_ncands; i++)
        if (probe_camera_class(g_cands[i])) return g_cands[i];
    return 0;
}

/* ---- il2cpp's own metadata lookup ----------------------------------------
 *
 * The scan below identifies a class by its name string and then validates the
 * result through the field table, because a name string alone appears in method
 * names, generic instantiations and other tables. That validation has one blind
 * spot: Il2CppClass.fields stays null until the runtime initialises the class,
 * so a class that has never been used - exactly the state of a battle model
 * before the first match - looks like a false positive and is rejected.
 *
 * GameAssembly exports the lookup itself, so ask it. The scan stays as the
 * fallback for a build with the exports stripped. */
typedef struct {
    void*  domain;
    void*  (*domain_get)(void);
    void** (*domain_get_assemblies)(void*, size_t*);
    void*  (*assembly_get_image)(void*);
    void*  (*class_from_name)(void*, const char*, const char*);
    int    (*image_class_count)(void*);
    void*  (*image_class)(void*, int);
    int    ready;
} IL2CPP_API;

static IL2CPP_API g_api;

static void il2cpp_api_init(void) {
    HMODULE ga;
    if (g_api.ready) return;
    ga = GetModuleHandleA("GameAssembly.dll");
    if (!ga) {
        dlog("il2cpp api: GameAssembly.dll not loaded");
        return;
    }
    g_api.domain_get = (void* (*)(void))(uintptr_t)GetProcAddress(ga, "il2cpp_domain_get");
    g_api.domain_get_assemblies =
        (void** (*)(void*, size_t*))(uintptr_t)GetProcAddress(ga, "il2cpp_domain_get_assemblies");
    g_api.assembly_get_image =
        (void* (*)(void*))(uintptr_t)GetProcAddress(ga, "il2cpp_assembly_get_image");
    g_api.class_from_name =
        (void* (*)(void*, const char*, const char*))(uintptr_t)GetProcAddress(ga, "il2cpp_class_from_name");
    g_api.image_class_count =
        (int (*)(void*))(uintptr_t)GetProcAddress(ga, "il2cpp_image_get_class_count");
    g_api.image_class =
        (void* (*)(void*, int))(uintptr_t)GetProcAddress(ga, "il2cpp_image_get_class");
    if (!g_api.domain_get || !g_api.domain_get_assemblies || !g_api.assembly_get_image ||
        !g_api.class_from_name) {
        dlog("il2cpp api: exports missing");
        return;
    }
    g_api.domain = g_api.domain_get();
    g_api.ready = g_api.domain != NULL;
    dlog("il2cpp api: ready domain=%p", g_api.domain);
}

static uint64_t il2cpp_api_class(const char* ns, const char* name) {
    size_t n = 0, i;
    void** asms;
    if (!g_api.ready) return 0;
    asms = g_api.domain_get_assemblies(g_api.domain, &n);
    if (!asms || !n || n > 8192) return 0;
    for (i = 0; i < n; ++i) {
        void* img;
        void* cls;
        if (!PL((uint64_t)(uintptr_t)asms[i])) continue;
        img = g_api.assembly_get_image(asms[i]);
        if (!PL((uint64_t)(uintptr_t)img)) continue;
        cls = g_api.class_from_name(img, ns, name);
        if (PL((uint64_t)(uintptr_t)cls)) {
            dlog("il2cpp api: %s class=0x%llX fields=0x%llX count=%d", name,
                 (unsigned long long)(uintptr_t)cls,
                 (unsigned long long)rr_u64((uint64_t)(uintptr_t)cls + 0x80),
                 (int)(rr_u32((uint64_t)(uintptr_t)cls + 0x120) & 0xFFFFu));
            return (uint64_t)(uintptr_t)cls;
        }
    }
    dlog("il2cpp api: %s not found in %d assemblies", name, (int)n);
    return 0;
}

/* Namespace-agnostic sweep. il2cpp_class_from_name needs the namespace spelled
 * exactly, and this assembly does not put these types in the global one. Walk
 * each image's class table and compare Il2CppClass.name (+0x10). This is plain
 * in-process pointer work, so a full sweep of every image costs milliseconds
 * and gives the authoritative Il2CppClass* rather than a name hit that needs
 * validating through a field table the runtime may not have filled yet. */
static uint64_t il2cpp_api_class_scan(const char* want) {
    size_t n = 0, i;
    void** asms;
    int seen = 0;
    DWORD t0;
    if (!g_api.ready || !g_api.image_class_count || !g_api.image_class) {
        dlog("il2cpp api: image enumeration exports missing");
        return 0;
    }
    t0 = GetTickCount();
    asms = g_api.domain_get_assemblies(g_api.domain, &n);
    if (!asms || !n || n > 8192) return 0;
    for (i = 0; i < n; ++i) {
        void* img;
        int c, k;
        if (!PL((uint64_t)(uintptr_t)asms[i])) continue;
        img = g_api.assembly_get_image(asms[i]);
        if (!PL((uint64_t)(uintptr_t)img)) continue;
        c = g_api.image_class_count(img);
        if (c <= 0 || c > 60000) continue;
        for (k = 0; k < c; ++k) {
            uint64_t cls = (uint64_t)(uintptr_t)g_api.image_class(img, k);
            char nm[128] = {0}, nsp[128] = {0};
            if (!PL(cls)) continue;
            ++seen;
            if (rr_cstr(rr_u64(cls + 0x10), nm, sizeof nm) <= 0) continue;
            if (strcmp(nm, want) != 0) continue;
            rr_cstr(rr_u64(cls + 0x18), nsp, sizeof nsp);
            dlog("il2cpp api: %s class=0x%llX ns='%s' fields=0x%llX count=%d "
                 "after %d classes %lums",
                 want, (unsigned long long)cls, nsp, (unsigned long long)rr_u64(cls + 0x80),
                 (int)(rr_u32(cls + 0x120) & 0xFFFFu), seen,
                 (unsigned long)GetTickCount() - (unsigned long)t0);
            return cls;
        }
    }
    dlog("il2cpp api: %s absent from %d classes in %d assemblies (%lums)", want, seen, (int)n,
         (unsigned long)GetTickCount() - (unsigned long)t0);
    return 0;
}

static uint64_t resolve_class(const char* name) {
    /* Retry across slices: a hit that no class references (for example a
     * method-name string) must not wedge the scan on the same window. */
    for (int attempt = 0; attempt < 6; ++attempt) {
        collect_hits(name);
        snprintf(g_dbg, sizeof(g_dbg), "hits=%ld", (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS));
        if (!g_nhits) continue;
        collect_candidates(name);
        snprintf(g_dbg, sizeof(g_dbg), "hits=%ld cands=%d",
                 (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS), g_ncands);
        for (int i = 0; i < g_ncands; i++) {
            if (probe_class(g_cands[i])) {
                snprintf(g_dbg, sizeof(g_dbg), "hits=%ld cands=%d accepted=%llX",
                         (long)(g_nhits < MAX_HITS ? g_nhits : MAX_HITS), g_ncands,
                         (unsigned long long)g_cands[i]);
                return g_cands[i];
            }
        }
        collect_hits_clear_hint();
    }
    return 0;
}

/* Transform pool. */
typedef struct {
    const ENT_CACHE* src;
    const uint16_t*  idx;
    int              count;
    int              need;
    float           (*dst)[6];
    uint8_t*         ok;
    volatile LONG    next;
    volatile LONG    done;
    volatile LONG    run;
} XF_JOB;

static XF_JOB   g_xf;
static HANDLE   g_xf_sem;
static HANDLE   g_xf_done;
static int      g_xf_started;

static DWORD WINAPI xf_thread(LPVOID p) {
    (void)p;
    for (;;) {
        WaitForSingleObject(g_xf_sem, INFINITE);
        if (!InterlockedCompareExchange(&g_xf.run, 0, 0)) return 0;
        for (;;) {
            LONG k = InterlockedIncrement(&g_xf.next) - 1;
            if (k >= g_xf.count) break;
            int i = g_xf.idx ? g_xf.idx[k] : (int)k;
            if (i >= RR_MAX_PLAYERS) continue;
            g_xf.ok[i] = rr_read(g_xf.src[i].tr + RR_OFF_CTM_X, g_xf.dst[i], TR_READ_LEN) ? 1 : 0;
        }
        if (InterlockedIncrement(&g_xf.done) == g_xf.need) SetEvent(g_xf_done);
    }
    return 0;
}

static void xf_pool_init(void) {
    /* Without threads xf_read_idx takes its sequential path: g_xf_started stays
     * 0, which is exactly the branch it already had for small batches. */
    if (g_xf_started || g_no_threads) return;
    g_xf_sem = CreateSemaphore(NULL, 0, XF_THREADS * 4, NULL);
    g_xf_done = CreateEvent(NULL, FALSE, FALSE, NULL);
    if (!g_xf_sem || !g_xf_done) return;
    for (int i = 0; i < XF_THREADS; i++)
        CreateThread(NULL, 0, xf_thread, NULL, 0, NULL);
    g_xf_started = 1;
}

static int xf_read_idx(const ENT_CACHE* src, const uint16_t* idx, int count,
                       float (*dst)[6], uint8_t* ok) {
    if (count <= 0) return 0;

    /* Prefer the batch IOCTL when supported. Retry it periodically after a
     * failure so a transient transport error does not permanently select the
     * thread-pool fallback.
     */
    static unsigned batch_retries;
    if (g_batch_state < 0 && (++batch_retries % 128u) == 0u) g_batch_state = 0;
    if (g_batch_state >= 0 && count <= BATCH_MAX) {
        static RR_RD_REQ reqs[BATCH_MAX];
        for (int k = 0; k < count; k++) {
            int i = idx[k];
            reqs[k].addr = src[i].tr + RR_OFF_CTM_X;
            reqs[k].size = TR_READ_LEN;
            reqs[k].dst = dst[i];
        }
        int r = rr_read_batch(reqs, count);
        if (r == -1) {
            g_batch_state = -1;
        } else {
            int good = 0;
            for (int k = 0; k < count; k++) {
                int i = idx[k];
                const float* f = dst[i];
                ok[i] = (f[0] != 0.0f || f[1] != 0.0f || f[2] != 0.0f ||
                         f[3] != 0.0f || f[4] != 0.0f || f[5] != 0.0f) ? 1 : 0;
                good += ok[i];
            }
            return good;
        }
    }

    if (!g_xf_started || count <= 3) {
        for (int k = 0; k < count; k++) {
            int i = idx[k];
            ok[i] = rr_read(src[i].tr + RR_OFF_CTM_X, dst[i], TR_READ_LEN) ? 1 : 0;
        }
        return count;
    }

    g_xf.src = src;
    g_xf.idx = idx;
    g_xf.count = count;
    g_xf.dst = dst;
    g_xf.ok = ok;
    g_xf.next = 0;
    g_xf.done = 0;
    int workers = count < XF_THREADS ? count : XF_THREADS;
    g_xf.need = workers;
    InterlockedExchange(&g_xf.run, 1);
    ReleaseSemaphore(g_xf_sem, workers, NULL);
    WaitForSingleObject(g_xf_done, 50);
    return count;
}

static int xf_read(const ENT_CACHE* src, int n, float (*dst)[6], uint8_t* ok) {
    static uint16_t all[RR_MAX_PLAYERS];
    int c = n < RR_MAX_PLAYERS ? n : RR_MAX_PLAYERS;
    for (int i = 0; i < c; i++) all[i] = (uint16_t)i;
    return xf_read_idx(src, all, c, dst, ok);
}

/* Skeleton. */
typedef struct { uint64_t cfg; int count, stride, loff, length, group[4]; int ok; } SKELCFG;
static SKELCFG g_skelcfg;

static int skel_config(uint64_t cfg) {
    if (g_skelcfg.ok && g_skelcfg.cfg == cfg) return 1;
    memset(&g_skelcfg, 0, sizeof(g_skelcfg));
    int count = rr_i32(cfg + 0x10);
    int stride = rr_i32(cfg + 0x14);
    int loff = rr_i32(cfg + 0x18);
    int length = rr_i32(cfg + 0x20);
    int group[4] = { rr_i32(cfg + 0x48), rr_i32(cfg + 0x44), rr_i32(cfg + 0x40), rr_i32(cfg + 0x38) };
    if (count < 2 || count > RR_MAX_BONES || stride < 9 || stride > 16 || loff < 0 || loff + 3 >= stride || length < 0 || length >= stride) return 0;
    for (int i = 0; i < 4; ++i) if (group[i] < 0 || group[i] >= count) return 0;
    g_skelcfg.cfg = cfg;
    g_skelcfg.count = count;
    g_skelcfg.stride = stride;
    g_skelcfg.loff = loff;
    g_skelcfg.length = length;
    memcpy(g_skelcfg.group, group, sizeof(group));
    g_skelcfg.ok = 1;
    return 1;
}

static int build_bones(uint64_t skel, float yaw, float px, float py, float pz,
                       float out[RR_MAX_BONES][3]) {
    if (!PL(skel)) return 0;
    uint64_t cfg = rr_u64(skel + 0x10);
    uint64_t arr = rr_u64(skel + 0x18);
    if (!PL(cfg) || !PL(arr)) return 0;
    if (!skel_config(cfg)) return 0;
    int count = g_skelcfg.count, stride = g_skelcfg.stride, loff = g_skelcfg.loff;

    static float bd[128];
    int need = count * stride;
    if (need > (int)(sizeof(bd) / sizeof(bd[0]))) return 0;
    if (!rr_read(arr + 0x20, bd, (size_t)need * 4)) return 0;

    float q[4] = { 0, 0, 0, 1 };
    float p[3] = { 0, 0, 0 };
    float s = sinf(yaw), c = cosf(yaw);
    for (int i = 0; i < count; i++) {
        const float* b = bd + (size_t)i * (size_t)stride;
        float lx = b[loff+0], ly = b[loff+1], lz = b[loff+2], lw = b[loff+3];
        float len = b[g_skelcfg.length];
        float qlen = lx*lx + ly*ly + lz*lz + lw*lw;
        if (!isfinite(qlen) || qlen < 0.25f || qlen > 2.25f || !isfinite(len) || len < 0 || len > 3.0f) return 0;
        float ax=q[0], ay=q[1], az=q[2], aw=q[3];
        q[0] = aw*lx + ax*lw + ay*lz - az*ly;
        q[1] = aw*ly - ax*lz + ay*lw + az*lx;
        q[2] = aw*lz + ax*ly - ay*lx + az*lw;
        q[3] = aw*lw - ax*lx - ay*ly - az*lz;

        float vx = 0, vy = 0, vz = len;
        float cx = q[1]*vz - q[2]*vy;
        float cy = q[2]*vx - q[0]*vz;
        float cz = q[0]*vy - q[1]*vx;
        float dx = vx + 2*(q[3]*cx + q[1]*cz - q[2]*cy);
        float dy = vy + 2*(q[3]*cy + q[2]*cx - q[0]*cz);
        float dz = vz + 2*(q[3]*cz + q[0]*cy - q[1]*cx);
        if (i > 0) { p[0] += dx; p[1] += dy; p[2] += dz; }

        float wx = p[0], wy = p[2], wz = p[1];
        out[i][0] = px + wx * c + wz * s;
        out[i][1] = py + wy;
        out[i][2] = pz - wx * s + wz * c;
        if (!isfinite(out[i][0]) || !isfinite(out[i][1]) || !isfinite(out[i][2]) ||
            fabsf(out[i][0] - px) > 4 || fabsf(out[i][1] - py) > 4 || fabsf(out[i][2] - pz) > 4) return 0;
    }
    return count;
}

/* Unity 6 native TransformAccess: a 48-byte local TRS array and a parent
 * index array. Both are read in two bounded snapshots per character. */
static int mesh_point(const MESH_TRS* trs, const int* parents, int count, int index, RR_V3* out) {
    if (index < 0 || index >= count) return 0;
    RR_V3 v = { trs[index].p[0], trs[index].p[1], trs[index].p[2] };
    int parent = parents[index], steps = 0;
    while (parent >= 0 && parent < count && steps++ < 128) {
        const MESH_TRS* m = &trs[parent];
        float x=v.x*m->s[0], y=v.y*m->s[1], z=v.z*m->s[2];
        float qx=m->q[0], qy=m->q[1], qz=m->q[2], qw=m->q[3];
        float tx=2*(qy*z-qz*y), ty=2*(qz*x-qx*z), tz=2*(qx*y-qy*x);
        v.x=m->p[0]+x+qw*tx+(qy*tz-qz*ty);
        v.y=m->p[1]+y+qw*ty+(qz*tx-qx*tz);
        v.z=m->p[2]+z+qw*tz+(qx*ty-qy*tx);
        parent = parents[parent];
    }
    if (parent != -1 || !isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z)) return 0;
    *out = v; return 1;
}

static int read_mesh_array(uint64_t address, void* dst, size_t size) {
    for (size_t off=0;off<size;) {
        size_t part=size-off; if (part>0x10000) part=0x10000;
        if (!rr_read(address+off,(uint8_t*)dst+off,part)) return 0;
        off+=part;
    }
    return 1;
}

static void diag_native_names(FILE* f, uint64_t native) {
    for (unsigned off=0;off<0x100;off+=8) {
        uint64_t p=rr_u64(native+off); char name[128];
        if (!PL(p)) continue;
        if (ascii_at(rr_u64(p+0x50),name,sizeof(name)))
            fprintf(f,"  offset=%X possible_gameobject_name=%s\n",off,name);
        if (ascii_at(p,name,sizeof(name)) && (strstr(name,"jnt") || strstr(name,"arm")))
            fprintf(f,"  offset=%X possible_name=%s\n",off,name);
    }
}

static void diag_validate_bone_names(const int* map, const uint64_t* slots) {
    if (!g_pose_diag_enabled) return;
    for (int b=0;b<RR_CHAM_BONES;++b) {
        if(map[b]<0)continue;
        uint64_t native=slots[map[b]], object=PL(native)?rr_u64(native+0x20):0;
        char name[128];
        if (!PL(object) || !ascii_at(rr_u64(object+0x50),name,sizeof(name))) continue;
        ++g_pose_diag.named_joints;
        if (strcmp(name,rr_cham_bones[b].name)) {
            ++g_pose_diag.mismatched_joints; ++g_pose_diag.mismatch_by_bone[b];
            FILE* f=fopen("rig-name-mismatches.log","a");
            if (f) { fprintf(f,"bone=%d expected=%s actual=%s\n",b,rr_cham_bones[b].name,name); fclose(f); }
        }
    }
}

/* Bound the hot-path reads to the mapped joints and their ancestors. */
static void cache_mesh_span(ENT_CACHE* e, const int* parents, int count) {
    int first = count, last = -1;
    for (int i = 0; i < 5 + RR_CHAM_BONES; ++i) {
        int index = i < 5 ? e->mesh_idx[i] : e->cham_idx[i - 5];
        int depth = 0;
        while (index >= 0 && index < count && depth++ < 128) {
            if (index < first) first = index;
            if (index > last) last = index;
            index = parents[index];
        }
        if (index != -1) return;
    }
    e->mesh_first = first;
    e->mesh_span = last - first + 1;
}

/* Bind the complete renderer palette by exact native joint names within the
 * anchored spine subtree. Facial joints and attachment placeholders cannot
 * safely be disambiguated from similar rest translations alone. */
static int native_joint_belongs(uint64_t native, uint64_t hierarchy, int index) {
    uint8_t fields[12]; uint64_t owner; int slot;
    if (!PL(native) || !rr_read(native+0x28,fields,sizeof(fields))) return 0;
    memcpy(&owner,fields,8); memcpy(&slot,fields+8,4);
    return owner==hierarchy && slot==index;
}

static void cache_cham_rig(ENT_CACHE* e, const ENT_CACHE* previous) {
    uint64_t h=e->mesh_h, matrices=rr_u64(h+0x18), parent_addr=rr_u64(h+0x20), pointer_addr=rr_u64(h+0x30);
    int count=rr_i32(h+0x10);
    if (count<1 || count>2048 || !PL(matrices) || !PL(parent_addr) || !PL(pointer_addr)) return;
    int parents[2048], map[RR_CHAM_BONES]; uint64_t slots[2048];
    if (!read_mesh_array(pointer_addr,slots,(size_t)count*sizeof(slots[0])) ||
        !read_mesh_array(parent_addr,parents,(size_t)count*sizeof(parents[0]))) return;
    int spine2=e->mesh_idx[3];
    if (spine2<0 || spine2>=count) return;
    map[0]=parents[spine2]; map[1]=spine2; map[2]=e->mesh_idx[2]; map[3]=e->mesh_idx[1]; map[4]=e->mesh_idx[0];
    for (int b=0;b<5;++b) {
        if (map[b]<0 || map[b]>=count || !PL(slots[map[b]]) ||
            (b>0 && parents[map[b]]!=map[b-1])) return;
    }
    if (previous && previous->cham_ready && previous->mesh_native[0]==e->mesh_native[0]) {
        int valid=1,complete=1;
        for (int b=0;b<5;++b) if (previous->cham_idx[b]!=map[b]) valid=0;
        for (int b=0;b<RR_CHAM_BONES;++b) {
            int idx=previous->cham_idx[b];
            if(idx<0 && !rr_cham_bones[b].required){complete=0;continue;}
            if (idx<0 || idx>=count || !PL(previous->cham_native[b]) || slots[idx]!=previous->cham_native[b] ||
                !native_joint_belongs(slots[idx],h,idx)) { valid=0; break; }
        }
        if (valid && complete && rr_rig_mapping_valid(previous->cham_idx,parents,count)) {
            memcpy(e->cham_idx,previous->cham_idx,sizeof(e->cham_idx));
            memcpy(e->cham_native,previous->cham_native,sizeof(e->cham_native));
            cache_mesh_span(e, parents, count);
            e->cham_ready=1; return;
        }
    }
    for (int b=5;b<RR_CHAM_BONES;++b) map[b]=-1;
    for (int i=0;i<count;++i) {
        if (!PL(slots[i]) || !rr_rig_descendant(parents,count,i,map[0]) || !native_joint_belongs(slots[i],h,i)) continue;
        uint64_t object=rr_u64(slots[i]+0x20);
        char name[128];
        if (!PL(object) || !ascii_at(rr_u64(object+0x50),name,sizeof(name))) continue;
        for (int b=0;b<RR_CHAM_BONES;++b) {
            if (strcmp(name,rr_cham_bones[b].name)) continue;
            if(map[b]==-2)break;
            if (map[b]>=0 && map[b]!=i) {
                if (g_pose_diag_enabled) { ++g_pose_diag.mapping_ambiguous; ++g_pose_diag.ambiguous_by_bone[b]; }
                if(rr_cham_bones[b].required)return;
                map[b]=-2;break;
            }
            map[b]=i;
            if (g_pose_diag_enabled) ++g_pose_diag.mapping_joints;
            break;
        }
    }
    for(int b=0;b<RR_CHAM_BONES;++b)if(map[b]<0)map[b]=-1;
    rr_rig_prune_optional(map,parents,count);
    if (!rr_rig_mapping_valid(map,parents,count)) {
        if (g_pose_diag_enabled) {
            static uint64_t recorded_root;
            if (recorded_root!=e->mesh_native[0]) {
                recorded_root=e->mesh_native[0];
                FILE* f=fopen("rig-mapping-missing.log","w");
                if (f) {
                    for (int b=0;b<RR_CHAM_BONES;++b)
                        if (map[b]<0) fprintf(f,"missing %d %s\n",b,rr_cham_bones[b].name);
                    fprintf(f,"head native name candidates:\n");
                    diag_native_names(f,e->mesh_native[0]);
                    fclose(f);
                }
            }
        }
        return;
    }
    diag_validate_bone_names(map,slots);
    for (int b=0;b<RR_CHAM_BONES;++b) { e->cham_idx[b]=map[b]; e->cham_native[b]=map[b]>=0?slots[map[b]]:0; }
    cache_mesh_span(e, parents, count);
    e->cham_ready=1;
}

static void cham_matrix_multiply(const float a[12], const float b[12], float out[12]) {
    for (int r=0;r<3;++r) {
        for (int c=0;c<3;++c)
            out[r*4+c]=a[r*4]*b[c]+a[r*4+1]*b[4+c]+a[r*4+2]*b[8+c];
        out[r*4+3]=a[r*4]*b[3]+a[r*4+1]*b[7]+a[r*4+2]*b[11]+a[r*4+3];
    }
}

static int cham_local_matrix(const MESH_TRS* t, float m[12]) {
    float x=t->q[0],y=t->q[1],z=t->q[2],w=t->q[3], sx=t->s[0],sy=t->s[1],sz=t->s[2];
    float norm=x*x+y*y+z*z+w*w;
    if (!isfinite(norm) || norm<0.25f || norm>2.25f || !isfinite(sx) || !isfinite(sy) || !isfinite(sz) ||
        !isfinite(t->p[0]) || !isfinite(t->p[1]) || !isfinite(t->p[2])) return 0;
    m[0]=(1-2*(y*y+z*z))*sx; m[1]=2*(x*y-z*w)*sy; m[2]=2*(x*z+y*w)*sz; m[3]=t->p[0];
    m[4]=2*(x*y+z*w)*sx; m[5]=(1-2*(x*x+z*z))*sy; m[6]=2*(y*z-x*w)*sz; m[7]=t->p[1];
    m[8]=2*(x*z-y*w)*sx; m[9]=2*(y*z+x*w)*sy; m[10]=(1-2*(x*x+y*y))*sz; m[11]=t->p[2];
    return 1;
}

static int vehicle_cham_matrix(const MESH_TRS* chain, int depth, float matrix[12]) {
    if (depth < 1 || depth > RR_VEHICLE_POSE_DEPTH) return 0;
    for (int i = depth - 1; i >= 0; --i) {
        MESH_TRS trs = chain[i];
        float norm = 0.0f;
        for (int axis = 0; axis < 4; ++axis) norm += trs.q[axis] * trs.q[axis];
        if (!(norm >= 0.9f && norm <= 1.1f)) return 0;
        float inverse_norm = 1.0f / sqrtf(norm);
        for (int axis = 0; axis < 4; ++axis) trs.q[axis] *= inverse_norm;
        float local[12];
        if (!cham_local_matrix(&trs, local)) return 0;
        if (i == depth - 1) memcpy(matrix, local, sizeof(local));
        else {
            float combined[12];
            cham_matrix_multiply(matrix, local, combined);
            memcpy(matrix, combined, sizeof(combined));
        }
    }
    return fabsf(matrix[3]) <= 500000.0f && fabsf(matrix[7]) <= 500000.0f &&
           fabsf(matrix[11]) <= 500000.0f;
}

typedef struct { int valid; float matrix[12]; } VEH_CHAM_POSE;
typedef struct {
    uint64_t world, object, links[RR_VEHICLE_POSE_DEPTH];
    int id, depth;
    DWORD valid_at;
} VEH_CHAM_KEY;

static void read_vehicle_pose_batch(RR_RD_REQ* requests, int count) {
    if (g_batch_state >= 0 && rr_read_batch(requests, count) >= 0) {
        g_batch_state = 1;
        return;
    }
    if (g_batch_state == 0) g_batch_state = -1;
    for (int i = 0; i < count; ++i) {
        MESH_TRS* trs = requests[i].dst;
        if (!rr_read(requests[i].addr, trs, sizeof(*trs))) trs->q[3] = NAN;
    }
}

static const VEH_CHAM_POSE* sample_vehicle_poses(const VEH_CACHE* vehicles, int count,
                                                 unsigned generation, DWORD now) {
    static VEH_CHAM_POSE poses[RR_MAX_VEHICLES];
    static MESH_TRS chains[RR_MAX_VEHICLES][RR_VEHICLE_POSE_DEPTH];
    static VEH_CHAM_KEY keys[RR_MAX_VEHICLES];
    static unsigned last_generation;
    static DWORD last_sample;
    if (!g_pose_clock_changed && last_generation == generation &&
        now - last_sample < (g_batch_state < 0 ? 8u : 4u)) return poses;
    last_generation = generation;
    last_sample = now;

    RR_RD_REQ requests[BATCH_MAX];
    int requested = 0;
    for (int i = 0; i < count; ++i) {
        for (int link = 0; link < vehicles[i].render_depth; ++link) {
            MESH_TRS* trs = &chains[i][link];
            trs->q[3] = NAN;
            requests[requested++] = (RR_RD_REQ){ vehicles[i].render_trs[link], sizeof(*trs), trs };
            if (requested == BATCH_MAX) {
                read_vehicle_pose_batch(requests, requested);
                requested = 0;
            }
        }
    }
    if (requested) read_vehicle_pose_batch(requests, requested);
    for (int i = 0; i < count; ++i) {
        const VEH_CACHE* vehicle = &vehicles[i];
        VEH_CHAM_KEY* key = &keys[i];
        int same_pose = key->world == g_world && key->object == vehicle->obj && key->id == vehicle->id &&
            key->depth == vehicle->render_depth && vehicle->render_depth > 0 &&
            memcmp(key->links, vehicle->render_trs, vehicle->render_depth * sizeof(key->links[0])) == 0;
        float matrix[12];
        if (vehicle_cham_matrix(chains[i], vehicle->render_depth, matrix)) {
            DWORD elapsed = now - key->valid_at;
            if (same_pose && poses[i].valid && elapsed > 0 && elapsed < 100) {
                float dx=matrix[3]-poses[i].matrix[3], dy=matrix[7]-poses[i].matrix[7];
                float dz=matrix[11]-poses[i].matrix[11];
                if (dx*dx+dy*dy+dz*dz < 4.0f) {
                    float blend=(float)elapsed/((float)elapsed+3.0f);
                    for (int c=0;c<12;++c)
                        matrix[c]=poses[i].matrix[c]+(matrix[c]-poses[i].matrix[c])*blend;
                }
            }
            memcpy(poses[i].matrix, matrix, sizeof(matrix));
            poses[i].valid = 1;
            key->world = g_world;
            key->object = vehicle->obj;
            key->id = vehicle->id;
            key->depth = vehicle->render_depth;
            memcpy(key->links, vehicle->render_trs, key->depth * sizeof(key->links[0]));
            key->valid_at = now;
        } else if (!same_pose || now - key->valid_at > 80) {
            poses[i].valid = 0;
        }
    }
    return poses;
}

static int cham_world_matrix(int index, int count, const MESH_TRS* trs, const int* parents,
                             float world[][12], uint8_t* ready) {
    int path[128], length=0, i=index;
    while (i>=0 && i<count && !ready[i]) {
        if (length>=128) return 0;
        for (int k=0;k<length;++k) if (path[k]==i) return 0;
        path[length++]=i; i=parents[i];
    }
    if (i!=-1 && (i<0 || i>=count)) return 0;
    while (length) {
        int node=path[--length], parent=parents[node]; float local[12];
        if (!cham_local_matrix(&trs[node],local)) return 0;
        if (parent<0) memcpy(world[node],local,sizeof(local));
        else { if (!ready[parent]) return 0; cham_matrix_multiply(world[parent],local,world[node]); }
        ready[node]=1;
    }
    return 1;
}

static int build_cham_skin(const ENT_CACHE* e, RR_PLAYER* p, const MESH_TRS* trs,
                            const int* parents, const uint64_t* slots, int first, int count) {
    if (!e->cham_ready) return 0;
    float world[2048][12]; uint8_t ready[2048]={0};
    for (int b=0;b<RR_CHAM_BONES;++b) {
        for(int k=0;k<3;++k)p->bone[b][k]=NAN;
        for(int k=0;k<12;++k)p->cham_skin[b][k]=NAN;
        int idx=e->cham_idx[b]-first;
        if (idx<0 || idx>=count || !PL(e->cham_native[b]) || slots[idx]!=e->cham_native[b] ||
            !cham_world_matrix(idx,count,trs,parents,world,ready)) {
            if(rr_cham_bones[b].required)return 0;continue;
        }
        float dx=world[idx][3]-p->pos.x, dy=world[idx][7]-p->pos.y, dz=world[idx][11]-p->pos.z;
        if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz) || dx*dx+dy*dy+dz*dz>36.0f) {
            if(rr_cham_bones[b].required)return 0;continue;
        }
        float skin[12]; int valid=1;
        cham_matrix_multiply(world[idx],rr_cham_bones[b].bind,skin);
        for (int component=0;component<12;++component)
            if (!isfinite(skin[component])) valid=0;
        if(!valid){if(rr_cham_bones[b].required)return 0;continue;}
        memcpy(p->cham_skin[b],skin,sizeof(skin));
        p->bone[b][0]=world[idx][3];
        p->bone[b][1]=world[idx][7];
        p->bone[b][2]=world[idx][11];
    }
    p->nbones=RR_CHAM_BONES; p->full_rig=1;
    p->bone_group[0]=RR_RIG_M_HEAD_1_JNT; p->bone_group[1]=RR_RIG_M_NECK_JNT;
    p->bone_group[2]=RR_RIG_M_SPINE_3_JNT; p->bone_group[3]=RR_RIG_M_SPINE_1_JNT;
    p->cham_valid=1; return 1;
}

static void reuse_cham_pose(const ENT_CACHE* e, const MOTION* m, RR_PLAYER* p,
                            RR_V3 origin, DWORD now) {
    if (!m->mesh_cham_valid || now - m->cham_time >= 100 ||
        (e->mesh_h && (m->mesh_h != e->mesh_h || m->mesh_head != e->mesh_native[0])) ||
        (e->cham_ready && m->cham_root != e->cham_native[0])) return;
    float dx = origin.x - m->cham_origin.x;
    float dy = origin.y - m->cham_origin.y;
    float dz = origin.z - m->cham_origin.z;
    if (dx*dx + dy*dy + dz*dz >= 0.25f) return;
    memcpy(p->cham_skin, m->cham_skin, sizeof(p->cham_skin));
    p->cham_sample_at = m->cham_time;
    p->cham_rig = m->cham_root;
    p->cham_valid = 1;
}

/* A single failed mesh read must not jump the box and skeleton back to the
 * replicated transform while the previous rendered pose is still valid. */
static int reuse_mesh_pose(const ENT_CACHE* e, const MOTION* m, RR_PLAYER* p,
                           RR_V3 origin, DWORD now) {
    if (!m->mesh_valid || m->mesh_nbones<1 || m->mesh_nbones>RR_MAX_BONES ||
        now - m->mesh_time >= 100 || !PL(e->mesh_h) ||
        m->mesh_h != e->mesh_h || m->mesh_head != e->mesh_native[0] ||
        m->mesh_cham_ready != e->cham_ready ||
        (e->cham_ready && m->cham_root != e->cham_native[0])) return 0;
    float dx = origin.x - m->mesh_origin.x, dy = origin.y - m->mesh_origin.y;
    float dz = origin.z - m->mesh_origin.z;
    /* A seated rig moves with the vehicle, so its cached pose can be carried
     * over a longer gap than a standing one before it is considered stale. */
    const float limit = p->inveh ? 4.0f : 0.5f;
    if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz) ||
        dx*dx + dy*dy + dz*dz >= limit*limit) return 0;
    memcpy(p->bone, m->mesh_bone, sizeof(m->mesh_bone));
    p->nbones=m->mesh_nbones; p->mesh_bones=1; p->full_rig=m->mesh_full_rig;
    memcpy(p->bone_group,m->mesh_group,sizeof(p->bone_group));
    if (p->full_rig) { p->pos=m->mesh_feet; p->head=m->mesh_top; }
    if (p->inveh) {
        /* Carry the cached world pose with the current root instead of leaving
         * the body behind a vehicle that moved since the last good read. */
        for (int b = 0; b < p->nbones; ++b) {
            p->bone[b][0] += dx; p->bone[b][1] += dy; p->bone[b][2] += dz;
        }
        if (p->full_rig) {
            p->pos.x += dx; p->pos.y += dy; p->pos.z += dz;
            p->head.x += dx; p->head.y += dy; p->head.z += dz;
        }
    }
    return 1;
}

static float diag_quat_similarity(const float a[4],const float b[4]) {
    float dot=0, aa=0, bb=0;
    for (int i=0;i<4;++i) { dot+=a[i]*b[i]; aa+=a[i]*a[i]; bb+=b[i]*b[i]; }
    if (!isfinite(dot) || aa<0.25f || bb<0.25f) return 0;
    return fabsf(dot)/sqrtf(aa*bb);
}

/* Diagnostic only: compare local bone rotations, before bind matrices or
 * smoothing. Also compare two immediate reads of the same native slots. */
static void diagnose_local_rotations(const ENT_CACHE* e, MOTION* motion,
                                     const MESH_TRS* trs, int first, int count,
                                     uint64_t matrices) {
    if (!g_pose_diag_enabled || !motion || !e->cham_ready) return;
    const int bone[3]={RR_RIG_M_NECK_JNT,RR_RIG_L_ARM_1_JNT,RR_RIG_R_ARM_1_JNT};
    float q[3][4]; RR_RD_REQ reads[3]; MESH_TRS again[3];
    for (int i=0;i<3;++i) {
        int index=e->cham_idx[bone[i]]-first;
        if (index<0 || index>=count) return;
        memcpy(q[i],trs[index].q,sizeof(q[i]));
        reads[i]=(RR_RD_REQ){matrices+(uint64_t)e->cham_idx[bone[i]]*sizeof(MESH_TRS),sizeof(MESH_TRS),&again[i]};
    }
    ++g_pose_diag.quat_samples;
    const float rest_arm[4]={.0322450772f,-.0249513127f,.499164045f,.865547776f};
    int both_rest=diag_quat_similarity(q[1],rest_arm)>.9990f && diag_quat_similarity(q[2],rest_arm)>.9990f;
    if (both_rest) ++g_pose_diag.both_arms_rest;
    if (motion->diag_quat_count>=2 &&
        diag_quat_similarity(motion->diag_quat[0][1],rest_arm)>.9990f &&
        diag_quat_similarity(motion->diag_quat[0][2],rest_arm)>.9990f &&
        !both_rest && diag_quat_similarity(q[1],motion->diag_quat[1][1])>.9962f &&
        diag_quat_similarity(q[2],motion->diag_quat[1][2])>.9962f)
        ++g_pose_diag.rest_reversions;
    if (motion->diag_quat_count>=2) for (int i=0;i<3;++i) {
        if (diag_quat_similarity(q[i],motion->diag_quat[0][i]) < .9763f &&
            diag_quat_similarity(q[i],motion->diag_quat[1][i]) > .9962f) {
            if (i==0) ++g_pose_diag.neck_reversals;
            else if (i==1) ++g_pose_diag.left_reversals;
            else ++g_pose_diag.right_reversals;
        }
    }
    for (int axis=0;axis<3;++axis) {
        int available=motion->diag_rotation_count;
        for (int length=1;length<=6 && length<available;++length) {
            if (diag_quat_similarity(q[axis],motion->diag_rotation_history[axis][length])<.9962f) continue;
            int apart=1;
            for (int j=0;j<length;++j)
                if (diag_quat_similarity(q[axis],motion->diag_rotation_history[axis][j])>=.9763f) { apart=0; break; }
            if (apart) { ++g_pose_diag.rotation_run_return[length-1]; break; }
        }
        for (int j=7;j>0;--j)
            memcpy(motion->diag_rotation_history[axis][j],motion->diag_rotation_history[axis][j-1],sizeof(q[axis]));
        memcpy(motion->diag_rotation_history[axis][0],q[axis],sizeof(q[axis]));
    }
    if (motion->diag_rotation_count<8) ++motion->diag_rotation_count;
    memcpy(motion->diag_quat[1],motion->diag_quat[0],sizeof(motion->diag_quat[0]));
    memcpy(motion->diag_quat[0],q,sizeof(q));
    if (motion->diag_quat_count<2) ++motion->diag_quat_count;
    if ((g_pose_diag.quat_samples & 7u)==0 && rr_read_batch(reads,3)==3) {
        ++g_pose_diag.pair_samples;
        for (int i=0;i<3;++i) if (diag_quat_similarity(q[i],again[i].q)<.9763f) {
            ++g_pose_diag.pair_changes; break;
        }
    }
}


static void filter_arm_branches(const ENT_CACHE* e,MOTION* motion,MESH_TRS* trs,int first,int count,
                                DWORD now) {
    if(!motion || !e->cham_ready)return;
    int reset=!motion->mesh_valid || motion->mesh_h!=e->mesh_h || motion->mesh_head!=e->mesh_native[0] ||
              motion->cham_root!=e->cham_native[0] || now-motion->mesh_time>=100;
    const int chain_parents[4]={-1,0,1,2};
    MESH_TRS torso[4];float torso_q[4][4];int valid_torso=1;
    for(int b=0;b<4;++b) {
        int index=e->cham_idx[b]-first;
        if(index<0 || index>=count){valid_torso=0;break;}
        torso[b]=trs[index];memcpy(torso_q[b],torso[b].q,sizeof(torso_q[b]));
    }
    RR_V3 torso_tip;
    if(valid_torso && mesh_point(torso,chain_parents,4,3,&torso_tip)) {
        int hold=rr_pose_gate_hold(&motion->torso_gate,torso_q,4,&torso_tip.x,now,reset);
        for(int b=0;b<4;++b) {
            if(hold)trs[e->cham_idx[b]-first]=motion->torso_trs[b];
            else motion->torso_trs[b]=torso[b];
        }
    }
    /* Head rotation is outside the spine/neck chain. Hold its facial subtree
       with it, so the face never mixes a transient head with accepted bones. */
    int head_index=e->cham_idx[RR_RIG_M_HEAD_1_JNT]-first;
    if(head_index>=0 && head_index<count) {
        float head_q[4][4]={0};memcpy(head_q[0],trs[head_index].q,sizeof(head_q[0]));
        int hold=rr_pose_gate_hold(&motion->head_gate,head_q,1,trs[head_index].p,now,reset);
        for(int b=RR_RIG_M_HEAD_1_JNT;b<RR_RIG_L_ARM_0_JNT;++b) {
            int index=e->cham_idx[b]-first,saved=b-RR_RIG_M_HEAD_1_JNT;
            if(index<0 || index>=count)continue;
            if(hold)trs[index]=motion->head_trs[saved];
            else motion->head_trs[saved]=trs[index];
        }
    }
    const int starts[2]={RR_RIG_L_ARM_0_JNT,RR_RIG_R_ARM_0_JNT};
    const int ends[2]={RR_RIG_L_ARMTWIST_JNT,RR_RIG_R_ARMTWIST_JNT};
    for(int side=0;side<2;++side) {
        float q[4][4];MESH_TRS branch[4];int valid=1;
        for(int j=0;j<4;++j) {
            int index=e->cham_idx[starts[side]+j]-first;
            if(index<0 || index>=count) {valid=0;break;}
            memcpy(q[j],trs[index].q,sizeof(q[j]));
            branch[j]=trs[index];
        }
        if(!valid)continue;
        RR_V3 tip;
        if(!mesh_point(branch,chain_parents,4,3,&tip))continue;
        int hold=rr_pose_gate_hold(&motion->arm_gate[side],q,4,&tip.x,now,reset);
        for(int b=starts[side];b<=ends[side];++b) {
            int index=e->cham_idx[b]-first, saved=b-RR_RIG_L_ARM_0_JNT;
            if(index<0 || index>=count)continue;
            if(hold) trs[index]=motion->arm_trs[saved];
            else motion->arm_trs[saved]=trs[index];
        }
        if(hold && g_pose_diag_enabled)++g_pose_diag.arm_branch_holds[side];
    }
}

/* Keep the published feet/top stable when a frame falls back to a different
 * anchor (rendered mesh pose vs replicated transform). Only small deltas are
 * blended, so real movement and teleports still pass through unchanged. */
static void stabilize_published(MOTION* m, RR_PLAYER* p, DWORD now) {
    if (!m || !p) return;
    if (m->pub_valid) {
        DWORD el = now - m->pub_time;
        if (el > 0 && el < 60) {
            /* Short tail: the rendered pose is already smooth, so a long blend
             * only adds lag to a fast-moving (or seated) target. */
            float b = (float)el / ((float)el + 3.0f);
            float dx = p->pos.x - m->pub_pos.x, dy = p->pos.y - m->pub_pos.y, dz = p->pos.z - m->pub_pos.z;
            if (isfinite(dx) && isfinite(dy) && isfinite(dz) && dx*dx + dy*dy + dz*dz < 1.44f) {
                p->pos.x = m->pub_pos.x + dx * b;
                p->pos.y = m->pub_pos.y + dy * b;
                p->pos.z = m->pub_pos.z + dz * b;
            }
            float hx = p->head.x - m->pub_top.x, hy = p->head.y - m->pub_top.y, hz = p->head.z - m->pub_top.z;
            if (isfinite(hx) && isfinite(hy) && isfinite(hz) && hx*hx + hy*hy + hz*hz < 1.44f) {
                p->head.x = m->pub_top.x + hx * b;
                p->head.y = m->pub_top.y + hy * b;
                p->head.z = m->pub_top.z + hz * b;
            }
        }
    }
    m->pub_pos = p->pos; m->pub_top = p->head;
    m->pub_time = now; m->pub_valid = 1;
}

static int build_mesh_bones(const ENT_CACHE* e, RR_PLAYER* p, DWORD now) {
    static int mesh_batch_state;
    if (!PL(e->mesh_h)) return 0;
    int use_cache=(br_get()->enabled || br_get()->show_skeleton || br_get()->cham_on ||
                   br_get()->aim_enabled) && !p->local;
    MOTION* motion=use_cache ? motion_slot(e->obj) : NULL;
    RR_V3 origin=p->pos;
    if (motion && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
        motion->mesh_head==e->mesh_native[0] && motion->mesh_cham_ready==e->cham_ready &&
        (!e->cham_ready || motion->cham_root==e->cham_native[0]) &&
        motion->mesh_nbones>0 && motion->mesh_nbones<=RR_MAX_BONES &&
        !g_pose_clock_changed && now-motion->mesh_time<4) {
        float dx=origin.x-motion->mesh_origin.x, dy=origin.y-motion->mesh_origin.y, dz=origin.z-motion->mesh_origin.z;
        if (dx*dx+dy*dy+dz*dz<0.25f) {
            memcpy(p->bone, motion->mesh_bone, sizeof(motion->mesh_bone));
            p->nbones=motion->mesh_nbones; p->mesh_bones=1; p->full_rig=motion->mesh_full_rig;
            memcpy(p->bone_group,motion->mesh_group,sizeof(p->bone_group));
            if (p->full_rig) { p->pos=motion->mesh_feet; p->head=motion->mesh_top; }
            reuse_cham_pose(e, motion, p, origin, now);
            stabilize_published(motion, p, now);
            return 1;
        }
    }
    if (motion && (motion->mesh_h!=e->mesh_h || motion->mesh_head!=e->mesh_native[0])) {
        motion->mesh_valid=0;
        motion->mesh_cham_valid=0;
        motion->diag_quat_count=0;
        motion->diag_rotation_count=0;
        motion->cham_hold_pending=0;
    }
    if (motion && e->cham_ready && motion->cham_root!=e->cham_native[0]) {
        motion->mesh_cham_valid=0;
        motion->diag_quat_count=0;
        motion->diag_rotation_count=0;
        motion->cham_hold_pending=0;
    }
    /* +0x10 is the allocated array size; +0x38 is a free-list index and can
     * be smaller than a valid index or -1. Verify each slot's native pointer. */
    uint8_t header[0x28]; int count=0; uint64_t matrices=0,parents=0,pointers=0;
    if (!rr_read(e->mesh_h+0x10,header,sizeof(header))) return 0;
    memcpy(&count,header,4); memcpy(&matrices,header+8,8);
    memcpy(&parents,header+0x10,8); memcpy(&pointers,header+0x20,8);
    if (count <= 0 || count > 2048 || !PL(matrices) || !PL(parents) || !PL(pointers)) return 0;
    int first = e->mesh_span > 0 ? e->mesh_first : 0;
    if (e->mesh_span > 0) {
        if (first < 0 || first >= count || e->mesh_span > count - first) return 0;
        count = e->mesh_span;
    }
    MESH_TRS trs[2048]; int hierarchy[2048]; uint64_t slots[2048]; RR_V3 pt[5];
    RR_RD_REQ reads[] = {
        {matrices + (uint64_t)first * sizeof(trs[0]), count * sizeof(trs[0]), trs},
        {parents + (uint64_t)first * sizeof(hierarchy[0]), count * sizeof(hierarchy[0]), hierarchy},
        {pointers + (uint64_t)first * sizeof(slots[0]), count * sizeof(slots[0]), slots},
    };
    int copied = -1;
    if (mesh_batch_state >= 0 && reads[0].size + reads[1].size + reads[2].size <= 0xF000) {
        copied = rr_read_batch(reads, (int)_countof(reads));
        if (copied >= 0 && copied != _countof(reads)) return 0;
        if (copied >= 0) mesh_batch_state = 1;
        else if (!mesh_batch_state) mesh_batch_state = -1;
    }
    if (copied < 0) for (size_t i = 0; i < _countof(reads); ++i) {
        if (!read_mesh_array(reads[i].addr, reads[i].dst, reads[i].size)) return 0;
    }
    for (int i = 0; i < count; ++i) {
        int parent = hierarchy[i];
        if (parent != -1) hierarchy[i] = parent >= first && parent < first + count ? parent - first : -2;
    }
    diagnose_local_rotations(e,motion,trs,first,count,matrices);
#ifdef RR_CAPTURE_LOCAL
    RR_CAPTURE_LOCAL(e,trs,first,count,now);
#endif
    filter_arm_branches(e,motion,trs,first,count,now);
    /* The replicated transform of a seated character can trail the rendered
     * vehicle pose by more than a metre at speed. The native slot checks above
     * already prove the rig belongs to this character, so allow a wider window
     * while seated instead of rejecting the pose and snapping the box back to
     * the 20 Hz transform. */
    const float tol_xz = p->inveh ? 12.0f : 2.0f;
    const float tol_y  = p->inveh ? 8.0f : 3.0f;
    for (int i = 0; i < 5; ++i) {
        int index = e->mesh_idx[i] - first;
        if (index < 0 || index >= count || !PL(e->mesh_native[i]) || slots[index] != e->mesh_native[i]) return 0;
        if (!mesh_point(trs, hierarchy, count, index, &pt[i])) return 0;
        if (fabsf(pt[i].x-p->pos.x)>tol_xz || fabsf(pt[i].y-p->pos.y)>tol_y ||
            fabsf(pt[i].z-p->pos.z)>tol_xz) return 0;
    }
    RR_V3 chain[7] = { pt[4], pt[4], pt[3], pt[2], pt[1], pt[0], pt[0] };
    chain[1].y += p->crouch == 1 ? 0.48f : 0.88f; /* pelvis estimate */
    chain[6].y += 0.10f; /* top of head estimate */
    for (int i = 0; i < 7; ++i) {
        p->bone[i][0]=chain[i].x; p->bone[i][1]=chain[i].y; p->bone[i][2]=chain[i].z;
    }
    p->nbones=7;
    p->full_rig=0;
    p->bone_group[0]=5; p->bone_group[1]=4; p->bone_group[2]=3; p->bone_group[3]=1;
    p->mesh_bones=1;
    if (e->cham_ready && !build_cham_skin(e,p,trs,hierarchy,slots,first,count)) {
        /* build_cham_skin() clears p->bone before it samples the full rig. On
         * failure the validated seven-joint chain is still the best pose we
         * have; restore it so the in-process box and skeleton stay on the rig
         * instead of snapping back to the replicated transform. */
        for (int i = 0; i < 7; ++i) {
            p->bone[i][0]=chain[i].x; p->bone[i][1]=chain[i].y; p->bone[i][2]=chain[i].z;
        }
        p->nbones=7; p->full_rig=0; p->mesh_bones=1;
        /* A single failed sample should not blink the cham off; reuse the last
         * good pose when it is recent and belongs to the same rig. */
        if (motion && motion->mesh_cham_valid && motion->cham_root == e->cham_native[0] &&
            now - motion->cham_time < 50) {
            memcpy(p->cham_skin, motion->cham_skin, sizeof(p->cham_skin));
            p->cham_valid = 1;
            p->cham_sample_at = motion->cham_time;
        } else {
            p->cham_valid=0;
        }
    }
    if (p->cham_valid) {
        /* Blend the new joint matrices with the previous frame's pose. The
         * mesh is sampled asynchronously while the animator writes it, so raw
         * samples carry per-frame noise; the vehicle chams already smooth this
         * way. Keep the blend short so intentional motion is not delayed. */
        if (motion && motion->mesh_cham_valid && motion->cham_root == e->cham_native[0]) {
            DWORD elapsed = now - motion->cham_time;
            if (elapsed > 0 && elapsed < 60) {
                /* Separate sampling noise from real motion: blend only when the
                 * joints barely moved, otherwise the smoothing itself would lag
                 * behind a running or strafing target. */
                float move = 0.0f;
                int counted = 0;
                for (int b = 0; b < RR_CHAM_BONES; ++b) {
                    float dx = p->cham_skin[b][3]  - motion->cham_skin[b][3];
                    float dy = p->cham_skin[b][7]  - motion->cham_skin[b][7];
                    float dz = p->cham_skin[b][11] - motion->cham_skin[b][11];
                    if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz)) continue;
                    move += dx*dx + dy*dy + dz*dz;
                    ++counted;
                }
                float blend = 1.0f;
                if (counted > 0 && move / (float)counted < 0.0025f)   /* < 5 cm rms */
                    blend = (float)elapsed / ((float)elapsed + 4.0f);
                for (int b = 0; b < RR_CHAM_BONES; ++b) {
                    for (int c = 0; c < 12; ++c) {
                        float prev = motion->cham_skin[b][c];
                        if (!isfinite(prev) || !isfinite(p->cham_skin[b][c])) continue;
                        p->cham_skin[b][c] = prev + (p->cham_skin[b][c] - prev) * blend;
                    }
                }
            }
        }
        p->cham_sample_at=now;
    }
    int top_bone=isfinite(p->bone[RR_RIG_M_HEAD_2_JNT][0]) ? RR_RIG_M_HEAD_2_JNT : RR_RIG_M_HEAD_1_JNT;
    RR_V3 top=p->full_rig ? (RR_V3){p->bone[top_bone][0],p->bone[top_bone][1],p->bone[top_bone][2]} : chain[6];
    if (motion) {
        if (p->cham_valid) {
            float hx=origin.x-motion->cham_origin.x, hy=origin.y-motion->cham_origin.y, hz=origin.z-motion->cham_origin.z;
            if (hx*hx+hy*hy+hz*hz>.0225f) motion->cham_hold_pending=0;
            if (g_pose_diag_enabled && !p->local) {
                if (p->inveh) {
                    ++g_pose_diag.seated_samples;
                    if (hx*hx+hy*hy+hz*hz>.0225f) ++g_pose_diag.seated_root_bypass;
                } else ++g_pose_diag.standing_samples;
            }
            if (g_pose_diag_enabled && motion->mesh_cham_valid && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
                motion->mesh_head==e->mesh_native[0] && motion->cham_root==e->cham_native[0] &&
                hx*hx+hy*hy+hz*hz<=.0225f && now-motion->cham_time<100) {
                const int bones[3]={RR_RIG_M_HEAD_1_JNT,RR_RIG_L_ARM_1_JNT,RR_RIG_R_ARM_1_JNT}; int mask=0;
                for (int b=0;b<3;++b) {
                    float sum=0;
                    for(int row=0;row<3;++row) for(int col=0;col<3;++col) {
                        int idx=row*4+col; float v=p->cham_skin[bones[b]][idx]-motion->cham_skin[bones[b]][idx];sum+=v*v;
                    }
                    if (sum>.16f) mask|=1<<b;
                }
                ++g_pose_diag.change_mask[mask];
            }
            if (motion->mesh_cham_valid && motion->mesh_valid && motion->mesh_h==e->mesh_h &&
                motion->mesh_head==e->mesh_native[0] && motion->cham_root==e->cham_native[0] &&
                hx*hx+hy*hy+hz*hz<=.0225f &&
                rr_cham_coherence_hold(motion->cham_skin,p->cham_skin,motion->cham_yaw,p->rot_yaw,
                                       now,now-motion->cham_time,&motion->cham_hold_since,&motion->cham_hold_pending)) {
                if (g_pose_diag_enabled) { ++g_pose_diag.held_spikes; if (p->inveh) ++g_pose_diag.seated_holds; }
                /* Hold the previous pose for this frame instead of dropping the
                 * character: the spike is discarded, but the cham does not
                 * blink off for a frame. */
                memcpy(p->cham_skin, motion->cham_skin, sizeof(p->cham_skin));
                p->cham_sample_at = motion->cham_time;
            }
            p->cham_sample_at = now;
            motion->cham_root = e->cham_native[0];
            motion->cham_time = now;
            motion->cham_origin = origin;
            motion->cham_yaw = p->rot_yaw;
            motion->mesh_cham_valid = 1;
            memcpy(motion->cham_skin,p->cham_skin,sizeof(motion->cham_skin));
        }
        motion->mesh_h=e->mesh_h; motion->mesh_head=e->mesh_native[0];
        motion->mesh_time=now; motion->mesh_origin=origin; motion->mesh_cham_ready=e->cham_ready;
        motion->mesh_nbones=p->nbones; motion->mesh_full_rig=p->full_rig;
        memcpy(motion->mesh_group,p->bone_group,sizeof(motion->mesh_group));
        motion->mesh_feet=pt[4]; motion->mesh_top=top;
        memcpy(motion->mesh_bone,p->bone,sizeof(motion->mesh_bone));
        motion->mesh_valid=1;
    }
    if (p->full_rig) { p->pos=pt[4]; p->head=top; }
    stabilize_published(motion, p, now);
    return 1;
}

#ifdef RR_PORT_DIAGNOSTICS
static int vehicle_marker_position(const VEH_CACHE* v, const RR_V3* model, RR_V3* out) {
    if (!PL(v->marker_transform) || !PL(v->marker_native) || !PL(v->marker_h) ||
        rr_u64(v->marker_transform+0x10)!=v->marker_native) return 0;
    uint8_t native_fields[12], header[0x28]; uint64_t h=0, matrices=0,parents=0,pointers=0;
    int capacity=0,idx=-1;
    if (!rr_read(v->marker_native+0x28,native_fields,sizeof(native_fields))) return 0;
    memcpy(&h,native_fields,8); memcpy(&idx,native_fields+8,4);
    if (h!=v->marker_h || !rr_read(h+0x10,header,sizeof(header))) return 0;
    memcpy(&capacity,header,4); memcpy(&matrices,header+8,8);
    memcpy(&parents,header+0x10,8); memcpy(&pointers,header+0x20,8);
    if (capacity<1 || capacity>2048 || idx!=v->marker_idx || idx<0 || idx>=capacity ||
        !PL(matrices) || !PL(parents) || !PL(pointers) || rr_u64(pointers+(uint64_t)idx*8)!=v->marker_native) return 0;
    MESH_TRS trs[2048]; int hierarchy[2048]; RR_V3 pos;
    if (!read_mesh_array(matrices,trs,(size_t)capacity*sizeof(trs[0])) ||
        !read_mesh_array(parents,hierarchy,(size_t)capacity*sizeof(hierarchy[0])) ||
        !mesh_point(trs,hierarchy,capacity,idx,&pos)) return 0;
    float x=pos.x-model->x,y=pos.y-model->y,z=pos.z-model->z;
    if (x*x+y*y+z*z>225.0f) return 0;
    *out=pos; return 1;
}

/* Camera. */
#endif
static int read_camera_from_local(RR_CAMERA* cam) {
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    int count = g_ncache;
    static ENT_CACHE loc[RR_MAX_PLAYERS];
    memcpy(loc, g_cache, sizeof(ENT_CACHE) * (size_t)count);
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    for (int i = 0; i < count; i++) {
        if (!loc[i].local) continue;
        float pos[3] = { 0, 0, 0 }, look[3] = { 0, 0, 0 };
        if (!rr_read(loc[i].tr + RR_OFF_CTM_X, pos, sizeof(pos))) return 0;
        uint64_t lm = rr_u64(loc[i].obj + RR_OFF_LOOK_MODEL);
        if (!PL(lm)) return 0;
        if (!rr_read(lm + 0x10, look, sizeof(look))) return 0;
        float len = sqrtf(look[0]*look[0] + look[1]*look[1] + look[2]*look[2]);
        if (len < 0.5f) return 0;
        look[0] /= len; look[1] /= len; look[2] /= len;
        /* Eye position, no lateral offset: the 2.5 m third-person pull-back made
         * the projection drift as the look direction changed. */
        cam->pos.x = pos[0];
        cam->pos.y = pos[1] + 1.60f;
        cam->pos.z = pos[2];
        cam->fwd.x = look[0]; cam->fwd.y = look[1]; cam->fwd.z = look[2];
        cam->rot.w = 1.0f;
        cam->fov = g_fov;
        cam->model_fov = g_fov;
        cam->fov_source = 0;
        cam->pose_source = 0;
        cam->valid = 1;
        return 1;
    }
    return 0;
}

static int read_camera(RR_CAMERA* cam) {
    memset(cam, 0, sizeof(*cam));
    /* The real camera is third-person and sits on the player: use it whenever it
     * is near them. The local-eye fallback is first-person, which offsets every
     * marker, so it is only used when no plausible camera exists. */
    RR_CAMERA model;
    int model_ok = 0;
    memset(&model, 0, sizeof(model));
    if (camera_near_local(g_cam_obj) == 1) {
        uint8_t buf[0x50];
        if (rr_read(g_cam_obj + RR_OFF_CAM_POS, buf, sizeof(buf))) {
            memcpy(&model.pos, buf + 0x00, sizeof(RR_V3));
            memcpy(&model.rot, buf + (RR_OFF_CAM_ROT - RR_OFF_CAM_POS), sizeof(RR_Q4));
            memcpy(&model.fwd, buf + (RR_OFF_CAM_FWD - RR_OFF_CAM_POS), sizeof(RR_V3));
            memcpy(&model.right, buf + (RR_OFF_CAM_RIGHT - RR_OFF_CAM_POS), sizeof(RR_V3));
            memcpy(&model.up, buf + (RR_OFF_CAM_UP - RR_OFF_CAM_POS), sizeof(RR_V3));
            model.valid = 1;
            model.model_source = g_cam_obj;
            model_ok = 1;
        }
    }

    BRAIN_CAMERA brain;
    int brain_err = 0;
    int brain_ok = read_brain_camera(&brain, &brain_err);
    float d2 = 0.0f;
    int brain_near = 0;
    if (brain_ok && brain.pose_ok && model_ok) {
        float bdx = brain.pos.x - model.pos.x;
        float bdy = brain.pos.y - model.pos.y;
        float bdz = brain.pos.z - model.pos.z;
        d2 = bdx*bdx + bdy*bdy + bdz*bdz;
        /* A dormant or menu brain can be left far from the player's camera;
         * only trust its lens while it still describes the third-person rig. */
        brain_near = d2 <= 900.0f;
    }

    /* No camera model: the brain is the best pose available. */
    if (!model_ok) {
        if (brain_ok && brain.pose_ok) {
            cam->pos = brain.pos;
            cam->rot = brain.rot;
            cam->fwd = brain.fwd;
            cam->right = brain.right;
            cam->up = brain.up;
            cam->fov = brain.fov;
            cam->lens_shift_x = brain.shift_x;
            cam->lens_shift_y = brain.shift_y;
            cam->dutch = brain.dutch;
            cam->gate_fit = brain.gate_fit;
            cam->sensor_w = brain.sensor_w;
            cam->sensor_h = brain.sensor_h;
            cam->pose_source = 1;
            cam->fov_source = 1;
            cam->brain_err = brain_err;
            cam->model_fov = g_fov;
            cam->valid = 1;
            g_cam_fov_last = brain.fov;
            return 1;
        }
        return read_camera_from_local(cam);
    }

    /* Project with the BattleCameraModel pose, which the game keeps on the
     * rendered third-person rig, and take the lens from the brain: the model
     * carries no FOV, and the rendered FOV changes with aim and vehicle speed
     * (55..76 degrees), so a fixed 60 is what put markers off the model. */
    *cam = model;   /* keep model_source for the refresh path */
    cam->model_pos = model.pos;
    cam->model_fwd = model.fwd;
    cam->model_right = model.right;
    cam->model_up = model.up;
    cam->pose_source = 0;
    cam->brain_err = brain_err;
    cam->model_fov = g_fov;
    if (brain_ok && (!brain.pose_ok || brain_near)) {
        cam->fov = brain.fov;
        cam->lens_shift_x = brain.shift_x;
        cam->lens_shift_y = brain.shift_y;
        cam->gate_fit = brain.gate_fit;
        cam->sensor_w = brain.sensor_w;
        cam->sensor_h = brain.sensor_h;
        cam->fov_source = 1;
        g_cam_fov_last = brain.fov;
        if (brain.pose_ok) {
            cam->brain_pos_delta = sqrtf(d2);
            float dot = brain.fwd.x*model.fwd.x + brain.fwd.y*model.fwd.y + brain.fwd.z*model.fwd.z;
            if (dot > 1.0f) dot = 1.0f;
            if (dot < -1.0f) dot = -1.0f;
            cam->brain_angle_delta = acosf(dot) * 180.0f / 3.14159265f;
        }
    } else {
        cam->fov = g_cam_fov_last;
        cam->fov_source = 0;
    }
    cam->valid = 1;
    return 1;
}

/* Init. */
/* Diagnostic-only bootstrap: identify the character class from the live
 * UnityEntry roster instead of doing a full class discovery scan. */
int game_pose_diag_init(uint64_t world_hint) {
    ENTRY_ROOTS roots;
    if (!entry_roots(&roots)) {
        memset(&roots,0,sizeof(roots));
        if (!u_is(world_hint,"WorldEntitiesModel")) return 0;
        roots.world=world_hint;
    }
    uint64_t entries=0; int n=0, stride=0;
    uint64_t dict=rr_u64(roots.world + RR_OFF_WEM_BATTLE_CHARS);
    if (!u_dict(dict,&n,&entries,&stride) || stride!=0x18 || n<1 || n>4096) return 0;
    for (int i=0;i<n;++i) {
        uint64_t obj=rr_u64(entries+(uint64_t)i*stride+0x10);
        if (u_is(obj,"BattleCharacterModel")) { g_k_char=u_klass(obj); break; }
    }
    if (!g_k_char) return 0;
    g_world=roots.world; g_k_world=u_klass(roots.world); g_battle=roots.battle;g_battle_model=roots.battle_model;
    g_cam_obj=roots.camera; g_k_cam=roots.camera?u_klass(roots.camera):0;
    if (!g_cs_ready) { InitializeCriticalSection(&g_cache_cs); g_cs_ready=1; }
    xf_pool_init();
    find_heap_regions();
    instance_scan(g_inst_lo,g_inst_hi);
    if (InterlockedCompareExchange(&g_worker_started,1,0)==0 && !g_no_threads) {
        HANDLE worker=CreateThread(NULL,0,scan_worker,NULL,0,NULL);
        if (worker) CloseHandle(worker); else InterlockedExchange(&g_worker_started,0);
    }
    return 1;
}
int game_init(void) {
    uint32_t size = 0;
    if (!rr_module("GameAssembly.dll", &g_module, &size)) {
        set_status("GameAssembly.dll not found");
        return 0;
    }
    runtime_load();
    chain_load("robrun_chain.txt");
    g_cam_fov_last = g_fov;

    if (!g_cs_ready) { InitializeCriticalSection(&g_cache_cs); g_cs_ready = 1; }
    xf_pool_init();
    DWORD t0 = GetTickCount();
    dlog("init start pid=%u", g_rr_pid);

    /* Dynamic discovery: nothing from the previous process is trusted. */
    find_heap_regions();
    dlog("regions=%d after %lu ms", g_nregions, (unsigned long)(GetTickCount() - t0));

    /* Fast path: the managed UnityEntry chain reaches the world without the
     * native manager and without scanning every model class; the world's roster
     * then supplies the character class. */
    {
        ENTRY_ROOTS early;
        if (entry_roots_class(&early) && PL(early.world)) {
            g_world = early.world;
            g_battle = early.battle;
            g_battle_model = early.battle_model;
            g_k_world = u_klass(early.world);
            if (early.camera) {
                g_cam_obj = early.camera;
                g_k_cam = u_klass(early.camera);
            }
            if (!PL(g_k_char)) {
                uint64_t dict = rr_u64(g_world + RR_OFF_WEM_BATTLE_CHARS);
                int dn = 0, ds = 0;
                uint64_t de = 0;
                if (u_dict(dict, &dn, &de, &ds) && dn > 0 && ds >= 0x18) {
                    /* Skip empty hash slots (hash < 0): their value is not an
                     * object, and taking it used to poison the class. */
                    static uint8_t rowbuf[0x20000];
                    size_t bytes = (size_t)dn * (size_t)ds;
                    if (bytes <= sizeof(rowbuf) && rr_read(de, rowbuf, bytes)) {
                        for (int i = 0; i < dn && !PL(g_k_char); ++i) {
                            int32_t hash = 0;
                            memcpy(&hash, rowbuf + (size_t)i * (size_t)ds, 4);
                            if (hash < 0) continue;
                            uint64_t obj = 0;
                            memcpy(&obj, rowbuf + (size_t)i * (size_t)ds + 0x10, 8);
                            if (!PL(obj)) continue;
                            uint64_t k = rr_u64(obj);
                            if (PL(k) && class_named(k, "BattleCharacterModel")) g_k_char = k;
                        }
                    }
                }
            }
            dlog("fast entry world=0x%llX battle=0x%llX char=0x%llX",
                 (unsigned long long)g_world, (unsigned long long)g_battle,
                 (unsigned long long)g_k_char);
        }
    }
    if (!g_k_char || !class_named(g_k_char, "BattleCharacterModel"))
        g_k_char = 0;
    il2cpp_api_init();
    if (!g_k_char) {
        uint64_t k = il2cpp_api_class("", "BattleCharacterModel");
        if (!k) k = il2cpp_api_class_scan("BattleCharacterModel");
        if (k) { g_k_char = k; snprintf(g_dbg, sizeof(g_dbg), "via il2cpp api"); }
    }
    if (!g_k_char) g_k_char = resolve_class("BattleCharacterModel");
    if (!g_k_char) { set_status("BattleCharacterModel class not found [%s]", g_dbg); return 0; }
    dlog("char=0x%llX after %lu ms", (unsigned long long)g_k_char, (unsigned long)(GetTickCount() - t0));
    if (!g_k_cam || !class_named(g_k_cam, "BattleCameraModel")) g_k_cam = 0;
    if (!g_k_cam) {
        uint64_t k = il2cpp_api_class("", "BattleCameraModel");
        if (!k) k = il2cpp_api_class_scan("BattleCameraModel");
        if (k) g_k_cam = k;
    }
    if (!g_k_cam) g_k_cam = resolve_camera_class("BattleCameraModel");

    /* The scene-level battle container is not used for roster reads. Avoid
     * scanning the entire process for it during every initialization. */
    ENTRY_ROOTS roots;
    int entry_ok = entry_roots(&roots);
    dlog("entry_roots=%d world=0x%llX battle=0x%llX after %lu ms", entry_ok,
         (unsigned long long)roots.world, (unsigned long long)roots.battle,
         (unsigned long)(GetTickCount() - t0));
    if (entry_ok) {
        g_world = roots.world;
        g_k_world = u_klass(roots.world);
        g_battle = roots.battle;
        g_battle_model = roots.battle_model;
        if (roots.camera) g_cam_obj = roots.camera;
    }
    if (g_k_world && !class_named(g_k_world, "WorldEntitiesModel")) g_k_world = 0;
    if (!g_k_world) g_k_world = resolve_world_class();
    dlog("world_class=0x%llX after %lu ms", (unsigned long long)g_k_world,
         (unsigned long)(GetTickCount() - t0));
    if (g_k_world && !PL(g_world) && g_saved_pid == g_rr_pid &&
        PL(g_saved_world) && rr_u64(g_saved_world) == g_k_world)
        g_world = g_saved_world;
    if (!PL(g_world) && g_k_world) g_world = find_world_instance();
    dlog("world_instance=0x%llX after %lu ms", (unsigned long long)g_world,
         (unsigned long)(GetTickCount() - t0));
    /* Only the dictionary path may run here. A fresh attach often happens
     * before the world is loaded, and the heap fallback then scanned for
     * minutes inside this call, blocking the reader and the first snapshots.
     * The scan worker owns the fallback scan, so initialization stays short
     * and discovery can pick up the world as soon as it appears. */
    int n = PL(g_world) ? instance_scan(g_inst_lo, g_inst_hi) : 0;
    dlog("instance_scan=%d after %lu ms", n, (unsigned long)(GetTickCount() - t0));
    g_last_scan = GetTickCount();
    if (n > 0 && (!g_cam_obj || !camera_validate(g_cam_obj)))
        g_cam_obj = find_camera_scan();
    runtime_save();
    dlog("init done after %lu ms", (unsigned long)(GetTickCount() - t0));

    if (InterlockedCompareExchange(&g_worker_started, 1, 0) == 0 && !g_no_threads) {
        HANDLE worker = CreateThread(NULL, 0, scan_worker, NULL, 0, NULL);
        if (worker) CloseHandle(worker);
        else InterlockedExchange(&g_worker_started, 0);
    } else if (g_no_threads) {
        /* The flag stays set: game_pump() is the clock of the discovery engine. */
    }
    set_status("instance scan: %d characters, camera=%s", n,
               camera_near_local(g_cam_obj) == 1 ? "model" : "local");
    return n > 0;
}

int game_discovery_active(void) { return InterlockedCompareExchange(&g_worker_started, 0, 0) != 0; }

#ifdef RR_PORT_DIAGNOSTICS
int game_is_aiming(void) {
    uint64_t local = 0, world = g_world;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i = 0; i < g_ncache; ++i) if (g_cache[i].local) { local = g_cache[i].obj; break; }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!PL(world) || !PL(local) || rr_u64(world) != g_k_world || rr_u64(local) != g_k_char) return 0;
    uint64_t priv = rr_u64(local + 0x10);
    if (!PL(priv) || !class_named(rr_u64(priv), "BattleCharacterPrivateModel")) return 0;
    uint64_t aiming = rr_u64(priv + 0x1F0);
    if (!PL(aiming) || !class_named(rr_u64(aiming), "AimingModel")) return 0;
    uint64_t data = rr_u64(aiming + 0x10);
    if (!PL(data) || !class_named(rr_u64(data), "BoolData")) return 0;
    uint8_t value = 0;
    return rr_read(data + 0x18, &value, 1) && value == 1 && world == g_world;
}

int game_shot_event(void) {
    RR_TD* td = rr_td();
    uint64_t local=0, world=g_world;
    uint64_t cached_world = td ? td->cached_world : 0;
    uint64_t cached_local = td ? td->cached_local : 0;
    uint64_t cached_event = td ? td->cached_event : 0;
    DWORD validated_at = td ? td->validated_at : 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    for (int i=0;i<g_ncache;++i) if (g_cache[i].local) { local=g_cache[i].obj; break; }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);
    if (!PL(world) || !PL(local)) { if (td) td->cached_event=0; return -1; }
    DWORD now=GetTickCount();
    if (!PL(cached_event) || cached_world!=world || cached_local!=local || now-validated_at>=100) {
        cached_event=0;
        if (rr_u64(world)!=g_k_world || rr_u64(local)!=g_k_char) return -1;
        uint64_t priv=rr_u64(local+0x10);
        if (!PL(priv) || !class_named(rr_u64(priv),"BattleCharacterPrivateModel")) return -1;
        uint64_t event=rr_u64(priv+0x18);
        if (!PL(event) || !class_named(rr_u64(event),"EventModel") || world!=g_world) return -1;
        cached_world=world; cached_local=local; cached_event=event; validated_at=now;
        if (td) {
            td->cached_world = world;
            td->cached_local = local;
            td->cached_event = event;
            td->validated_at = now;
        }
    }
    uint8_t invoked=0;
    if (!rr_read(cached_event+0x10,&invoked,1) || invoked>1 || world!=g_world) {
        if (td) td->cached_event = 0;
        return -1;
    }
    return invoked ? 1 : 0;
}


#endif
/* Extrapolate the replicated position between observed updates.
 * The sampled build used roughly 50 ms network ticks. Estimate velocity from
 * position changes, then lead by elapsed time within a bounded window. This
 * is an estimate: stops and direction changes can temporarily be predicted
 * incorrectly. A successfully sampled live rig overrides this fallback.
 */
typedef struct { uint64_t key; RR_V3 raw, vel; DWORD changed; } EX_SLOT;
static EX_SLOT g_ex[RR_MAX_PLAYERS];

/* This is an inference, not replicated hidden state. Keep it bounded and
 * world-scoped so a disconnect cannot create a permanent ghost. */
typedef struct {
    int used, id, near_object, seen;
    int object_id, voice_candidate;
    uint64_t identity;
    DWORD last_seen, last_near_check, last_near;
    RR_V3 object_pos;
    RR_V3 object_anchor;
    unsigned relationships;
    int is_npc;
    char name[RR_NAME_MAX], role[20], weapon[20];
} HIDE_GUESS;
static HIDE_GUESS g_hide_guesses[RR_MAX_PLAYERS];
static uint64_t g_guess_world;

static int update_hide_guesses(RR_PLAYER* out, int count, int max, uint64_t world,
                               const HIDE_OBJECT* objects, int nobjects, DWORD now) {
    if (!world || g_guess_world != world) {
        memset(g_hide_guesses, 0, sizeof(g_hide_guesses));
        g_guess_world = world;
    }
    if (!world) return count;
    int have_local = 0;
    for (int i = 0; i < count; ++i) if (out[i].valid && out[i].local == RR_LOCAL_CONFIRMED) have_local = 1;
    if (!have_local) return count;
    for (int j = 0; j < RR_MAX_PLAYERS; ++j) g_hide_guesses[j].seen = 0;
    for (int i = 0; i < count; ++i) {
        RR_PLAYER* p = &out[i];
        if (!p->valid || p->local || p->is_loot || p->is_vehicle || p->id <= 0) continue;
        HIDE_GUESS* slot = NULL; HIDE_GUESS* free_slot = NULL;
        for (int j = 0; j < RR_MAX_PLAYERS; ++j) {
            HIDE_GUESS* g = &g_hide_guesses[j];
            if (g->used && g->id == p->id) { slot = g; break; }
            if (!free_slot && (!g->used || now - g->last_seen > 60000)) free_slot = g;
        }
        if (!slot) { if (!free_slot) continue; slot = free_slot; memset(slot, 0, sizeof(*slot)); slot->used = 1; slot->id = p->id; }
        slot->seen = 1; slot->last_seen = now; slot->relationships = p->relationships;
        snprintf(slot->name, sizeof(slot->name), "%s", p->name);
        slot->is_npc=p->is_npc;
        snprintf(slot->role, sizeof(slot->role), "%s", p->role);
        snprintf(slot->weapon, sizeof(slot->weapon), "%s", p->weapon);
        if (p->hidden_in_object || p->inveh) { slot->near_object = 0; continue; }
        if (!slot->last_near_check || now - slot->last_near_check >= 200) {
            slot->last_near_check = now; slot->near_object = 0; float closest = 4.0f;
            for (int j = 0; j < nobjects; ++j) {
                RR_V3 interaction=objects[j].has_interaction?objects[j].anchor:objects[j].pos;
                float dx = p->pos.x - interaction.x, dz = p->pos.z - interaction.z;
                float dy = fabsf(p->pos.y - objects[j].pos.y), d2 = dx*dx + dz*dz;
                if (dy <= 2.5f && d2 <= closest) {
                    closest = d2; slot->near_object = 1; slot->object_pos = objects[j].pos;
                    slot->object_id=objects[j].id;slot->object_anchor=objects[j].anchor;
                }
            }
            if (slot->near_object) slot->last_near = now;
        }
    }
    for (int j = 0; j < RR_MAX_PLAYERS; ++j) {
        HIDE_GUESS* g = &g_hide_guesses[j];
        if (!g->used || g->seen) continue;
        DWORD age = now - g->last_seen;
        if (age > 60000) { memset(g, 0, sizeof(*g)); continue; }
        if (age < 700 || !g->near_object || g->last_seen - g->last_near > 1000 || count >= max) continue;
        int still_present=0;
        for(int o=0;o<nobjects;++o)if(objects[o].id==g->object_id){still_present=1;break;}
        if(!still_present)continue;
        RR_PLAYER* p = &out[count++]; memset(p, 0, sizeof(*p));
        p->health = -1;
        p->valid = 1; p->id = g->id; p->relationships = g->relationships;
        p->hidden_in_object = 2; p->pos=g->object_pos;p->head=g->object_anchor;
        snprintf(p->name, sizeof(p->name), "%s", g->name);
        p->is_npc=g->is_npc;
        snprintf(p->role, sizeof(p->role), "%s", g->role);
        snprintf(p->weapon, sizeof(p->weapon), "%s", g->weapon);
    }
    return count;
}

/* Slot membership survives streamed-out character models. Account identity
 * prevents a recycled slot from inheriting the previous player's guess. */
static int apply_hide_signals(RR_PLAYER* out,int count,int max,uint64_t world,
                              const RR_HIDE_SLOT* slots,int nslots,int slots_known,
                              const HIDE_OBJECT* objects,int nobjects) {
    if(g_guess_world!=world){memset(g_hide_guesses,0,sizeof(g_hide_guesses));g_guess_world=world;}
    if(!slots_known)return count;
    int local_id=-1;
    for(int i=0;i<count;++i)if(out[i].valid&&out[i].local==RR_LOCAL_CONFIRMED)local_id=out[i].id;
    for(int j=0;j<RR_MAX_PLAYERS;++j) {
        HIDE_GUESS* g=&g_hide_guesses[j];if(!g->used)continue;
        const RR_HIDE_SLOT* slot=NULL;
        for(int s=0;s<nslots;++s)if(slots[s].id==g->id){slot=&slots[s];break;}
        if(!slot||(g->identity&&slot->identity&&g->identity!=slot->identity)) {memset(g,0,sizeof(*g));continue;}
        if(slot->identity)g->identity=slot->identity;
        /* A default -1 alone has not been validated as an absence signal.
           Only clear a voice candidate after observing its positive->-1. */
        if(g->voice_candidate&&slot->voice_known&&slot->voice_hide_id==-1) {
            g->near_object=0;g->voice_candidate=0;
        }
    }
    if(local_id<0)return count;
    for(int s=0;s<nslots;++s) {
        const RR_HIDE_SLOT* slot=&slots[s];
        if(slot->id==local_id||!slot->voice_known||slot->voice_hide_id<0)continue;
        const HIDE_OBJECT* object=NULL;
        for(int o=0;o<nobjects;++o)if(objects[o].id==slot->voice_hide_id){object=&objects[o];break;}
        if(!object)continue;
        int confirmed=object->occupant_known&&object->occupant==slot->id;
        if(object->occupant_known&&object->occupant>=0&&!confirmed)continue;
        RR_PLAYER* p=NULL;
        for(int i=0;i<count;++i)if(out[i].valid&&!out[i].is_vehicle&&!out[i].is_loot&&out[i].id==slot->id){p=&out[i];break;}
        HIDE_GUESS* history=NULL;
        for(int j=0;j<RR_MAX_PLAYERS;++j)if(g_hide_guesses[j].used&&g_hide_guesses[j].id==slot->id){history=&g_hide_guesses[j];break;}
        if(p&&(p->hidden_in_object==1||!confirmed)) {
            if(p->hidden_in_object==2&&history){history->voice_candidate=1;history->identity=slot->identity;}
            continue;
        }
        if(!p) {
            if(count>=max)continue;
            p=&out[count++];memset(p,0,sizeof(*p));p->id=slot->id;p->health=-1;p->armor=-1;p->crouch=-1;
            if(history) {
                p->relationships=history->relationships;
                p->is_npc=history->is_npc;
                snprintf(p->role,sizeof(p->role),"%s",history->role);
                snprintf(p->weapon,sizeof(p->weapon),"%s",history->weapon);
            }
            snprintf(p->name,sizeof(p->name),"%s",slot->name);
        }
        p->valid=1;p->hidden_in_object=confirmed?1:2;p->pos=object->pos;p->head=object->anchor;
        p->cham_valid=0;p->nbones=0;p->mesh_bones=0;p->full_rig=0;
        if(history){history->voice_candidate=1;history->identity=slot->identity;}
    }
    return count;
}

/* Read local-only weapon spread. +0x18 on BattleCharacterModel is Events,
 * so resolve the client through BattleEntitiesModel.Player instead. */
static void snapshot_read_spread(uint64_t character, RR_PLAYER* out) {
    if (!out) return;
    out->has_spread_data = out->has_fake_spread_data = 0;
    out->spread_value = out->spread_move = out->spread_air = 0.0f;
    out->spread_addr = out->fake_spread_addr = 0;
    if (!PL(character) || rr_u64(character) != g_k_char) return;
    uint64_t priv = rr_u64(character + RR_OFF_CHAR_PRIVATE);
    if (u_is(priv, "BattleCharacterPrivateModel")) {
        uint64_t model = rr_u64(priv + RR_OFF_PRIV_WEAPON_SPREAD);
        uint64_t data = u_is(model, "PrimitiveModel`1") ? rr_u64(model + 0x10) : 0;
        float spread;
        if (u_is(data, "FloatData") && rr_read(data + RR_OFF_PRIM_VALUE, &spread, sizeof(spread)) &&
            isfinite(spread) && spread >= 0.0f && spread <= 1000.0f) {
            out->spread_value = spread;
            out->spread_addr = data + RR_OFF_PRIM_VALUE;
            out->has_spread_data = 1;
        }
    }
    uint64_t world = g_world, battle = g_battle;
    if (!PL(world) || rr_u64(world) != g_k_world || !u_is(battle, "BattleEntitiesModel") ||
        rr_u64(battle + RR_OFF_BATTLE_WORLD) != world) return;
    uint64_t player = rr_u64(battle + RR_OFF_BATTLE_PLAYER);
    if (!u_is(player, "PlayerEntityModel") || rr_u64(player + RR_OFF_PLAYER_SERVER) != character) return;
    uint64_t client = rr_u64(player + RR_OFF_PLAYER_CLIENT);
    uint64_t fake = u_is(client, "PlayerClientModel") ? rr_u64(client + RR_OFF_CLIENT_FAKE_SPREAD) : 0;
    float components[3];
    if (!u_is(fake, "PlayerFakeSpreadModel") ||
        !rr_read(fake + RR_OFF_FAKE_SPREAD_VALUES, components, sizeof(components))) return;
    for (int i = 0; i < 3; ++i)
        if (!isfinite(components[i]) || fabsf(components[i]) > 1000.0f) return;
    if (world != g_world || battle != g_battle || rr_u64(player + RR_OFF_PLAYER_SERVER) != character) return;
    /* Actual layout is Spread, Air, Move: components[0] is not Air. */
    if (!out->has_spread_data && components[0] >= 0.0f) {
        out->spread_value = components[0];
        out->has_spread_data = 1;
    }
    out->spread_move = components[2];
    out->spread_air = components[1];
    out->fake_spread_addr = fake + RR_OFF_FAKE_SPREAD_VALUES;
    out->has_fake_spread_data = 1;
}

static int snapshot_position_ok(const float* f) {
    return isfinite(f[0]) && isfinite(f[1]) && isfinite(f[2]) &&
           fabsf(f[0]) <= 500000.0f && fabsf(f[1]) <= 500000.0f &&
           fabsf(f[2]) <= 500000.0f;
}

/* Identity transform of a model that the streamer has not positioned yet.
 * A real body almost never sits at the exact world origin; treating that value
 * as "no position yet" removes the first-entry frames where boxes were painted
 * at the origin. */
static int snapshot_position_unplaced(const float* f) {
    return fabsf(f[0]) < 0.05f && fabsf(f[1]) < 0.05f && fabsf(f[2]) < 0.05f;
}

/* Marker transform for one body. The simulated copy can exist before the
 * streamer positions it: its transform then reads identity while the
 * replicated server copy is already valid, which is what put ESP boxes in the
 * sky at raid entry. Keep the interpolated copy for smooth motion, but use the
 * replicated copy when the sim is unplaced or further from it than any normal
 * interpolation lead. */
static int read_body_transform(const ENT_CACHE* e, float f[6]) {
    if (!e || !f || !PL(e->tr) || !rr_read(e->tr + RR_OFF_CTM_X, f, TR_READ_LEN)) return 0;
    if (e->tr_sim && e->tr == e->tr_sim && PL(e->tr_server) && e->tr_server != e->tr_sim) {
        float server[6];
        if (rr_read(e->tr_server + RR_OFF_CTM_X, server, TR_READ_LEN)) {
            int fallback = 0, reason = 0;
            float sim[3] = { f[0], f[1], f[2] };
            if (!snapshot_position_ok(f) && snapshot_position_ok(server)) {
                memcpy(f, server, sizeof(server));
                fallback = 1; reason = 1;
            } else if (snapshot_position_ok(f) && snapshot_position_ok(server)) {
                float dx = f[0] - server[0], dy = f[1] - server[1], dz = f[2] - server[2];
                /* 30 m horizontal / 15 m vertical is far beyond a normal
                 * replication lead, so a wider gap means the sim is stale. */
                if (snapshot_position_unplaced(f) || dx * dx + dz * dz > 900.0f ||
                    fabsf(dy) > 15.0f) {
                    memcpy(f, server, sizeof(server));
                    fallback = 1;
                    reason = snapshot_position_unplaced(sim) ? 1 : 2;
                }
            }
            if (fallback) {
                static DWORD last_log;
                DWORD now = GetTickCount();
                if (!last_log || now - last_log >= 3000) {
                    last_log = now;
                    dlog("esp xf: id=%d reason=%d sim=%.1f,%.1f,%.1f server=%.1f,%.1f,%.1f",
                         (int)e->id, reason, (double)sim[0], (double)sim[1], (double)sim[2],
                         (double)server[0], (double)server[1], (double)server[2]);
                }
            }
        }
    }
    if (!snapshot_position_ok(f) || snapshot_position_unplaced(f)) return 0;
    return 1;
}

static int snapshot_read(RR_PLAYER* out, int max, RR_CAMERA* cam) {
    if (!out || max <= 0) return 0;
    BR_Config* cfg = br_get();
    LONG ex_n = 0;   /* markers led past the simulated tick this pass */

    /* Published snapshot: copied under the lock so the scan worker can swap in
     * a new roster without the read thread ever seeing a half-written entry. */
    static ENT_CACHE snap[RR_MAX_PLAYERS];
    static VEH_CACHE vsnap[RR_MAX_VEHICLES];
    static LOOT_CACHE lsnap[2 * RR_MAX_LOOT + RR_MAX_WORLD_MARKERS + RR_MAX_LOOT_ENTS];
    static HIDE_OBJECT hide_snap[RR_MAX_HIDE_OBJECTS];
    static RR_HIDE_SLOT hide_slots[RR_MAX_PLAYERS];
    int nl = 0;
    if (g_cs_ready) EnterCriticalSection(&g_cache_cs);
    int n = g_ncache < max ? g_ncache : max;
    if (n > 0) memcpy(snap, g_cache, sizeof(ENT_CACHE) * (size_t)n);
    uint64_t vehicle_world = g_world;
    unsigned vehicle_generation = g_vehicle_generation;
    int want_vehicles = cfg->vehicle_chams || cfg->show_vehicle_markers;
#ifdef RR_PORT_DIAGNOSTICS
    want_vehicles |= cfg->show_vehicles;
#endif
    int nv = want_vehicles && g_vehicle_world == vehicle_world ? g_nvehicles : 0;
    if (nv > 0) memcpy(vsnap, g_vehicles, sizeof(VEH_CACHE) * (size_t)nv);
    uint64_t loot_world = g_world;
    DWORD now = GetTickCount();
    int hide_fresh=g_hide_world==g_world&&now-g_hide_stamp<1500;
    int nhide = hide_fresh ? g_nhide_objects : 0;
    if (nhide > 0) memcpy(hide_snap, g_hide_objects, sizeof(hide_snap[0]) * (size_t)nhide);
    int hide_slots_known=hide_fresh&&g_hide_snapshot.slots_known;
    int nhide_slots=hide_slots_known?g_hide_snapshot.nslots:0;
    if(nhide_slots>0)memcpy(hide_slots,g_hide_snapshot.slots,sizeof(hide_slots[0])*(size_t)nhide_slots);
    const int loot_enabled[] = { cfg->show_loot, cfg->show_loot_nodes };
    for (int slot = 0; slot < 2; ++slot) {
        if (!loot_enabled[slot] || g_loot_world[slot] != loot_world || now - g_loot_stamp[slot] >= 5000) continue;
        int count = g_nloot[slot];
        memcpy(lsnap + nl, g_loot[slot], sizeof(LOOT_CACHE) * (size_t)count);
        nl += count;
    }
    if (g_markers_world == loot_world && now - g_markers_stamp < 5000) {
        memcpy(lsnap + nl, g_world_markers, sizeof(LOOT_CACHE) * (size_t)g_nworld_markers);
        nl += g_nworld_markers;
    }
    if (g_loot_ents_world == loot_world && now - g_loot_ents_stamp < 5000) {
        for (int i = 0; i < g_nloot_ents; ++i) {
            const LOOT_ENT_CACHE* entry = &g_loot_ents[i];
            if (entry->kind == 2 ? !cfg->show_loot_nodes : !cfg->show_loot) continue;
            int duplicate = 0;
            for (int j = 0; j < nl; ++j) if (lsnap[j].obj == entry->obj) { duplicate = 1; break; }
            if (duplicate) continue;
            LOOT_CACHE* loot = &lsnap[nl++];
            memset(loot, 0, sizeof(*loot));
            loot->pos = entry->pos; loot->kind = entry->kind; loot->rarity = entry->rarity;
            loot->id = entry->id; loot->obj = entry->obj;
            snprintf(loot->name, sizeof(loot->name), "%s", entry->name);
        }
    }
    if (g_cs_ready) LeaveCriticalSection(&g_cache_cs);

    RR_CAMERA camv;
    memset(&camv, 0, sizeof(camv));

    DWORD tnow = GetTickCount();
    DWORD pose_now = timeGetTime();

    const ENT_CACHE* local = NULL;
    for (int i = 0; i < n; ++i) {
        if (snap[i].local) { local = &snap[i]; break; }
    }
    int local_is_police = local && rr_role_category(local->role) == RR_ROLE_COP;
    const char* local_clan = local ? local->clan_tag : "";

    int written = 0;
    for (int i = 0; i < n && written < max; i++) {
        float f[6] = {0};
        if (snap[i].hidden_in_object) {
            f[0] = snap[i].hidden_pos.x; f[1] = snap[i].hidden_pos.y; f[2] = snap[i].hidden_pos.z;
            if (!snapshot_position_ok(f)) continue;
        } else if (!read_body_transform(&snap[i], f)) continue;

        /* velocity from the previous sample, smoothed; resets on teleports */
        MOTION* m = motion_slot(snap[i].obj);
        m->t = tnow;
        m->ok = 1;
        RR_V3 sampled_pos = { f[0], f[1], f[2] };
        RR_V3 replicated_vel = { 0.0f, 0.0f, 0.0f };
        int replicated_vel_valid = 0;
        unsigned replicated_lead_ms = 0;

        RR_PLAYER* p = &out[written];
        memset(p, 0, sizeof(*p));
        p->addr = snap[i].obj;
        p->id = snap[i].id;
        /* rr_player_prone only derives a stance while the field is unknown.
         * Zero from the memset would look like a confirmed standing value and
         * leave the ignore-prone switch with nothing to filter. */
        p->prone = -1;
        if (snap[i].cham_ready) p->cham_rig = snap[i].cham_native[0];
        p->health = -1;
        p->crouch = snap[i].crouch;
        p->knocked = snap[i].knocked;
        p->knocked_state = -1;
        p->knocked_src = snap[i].knocked_src;
        p->ko_end = snap[i].ko_end;
        p->rv_end = snap[i].rv_end;
        p->kd_end = snap[i].kd_end;
        uint64_t data = rr_u64(snap[i].obj + RR_OFF_CHAR_DATA);
        uint64_t common = PL(data) ? rr_u64(data + RR_OFF_DATA_COMMON) : 0;
        if (PL(common)) {
            /* Death, crouch and knockout are replicated in the common data.
             * The model-level IsDead handle can stay unset on a remote corpse
             * whose rig is still in the world, so the replicated flag is the
             * primary source for the ignore-dead switch. */
            uint8_t flag = 0;
            uint64_t ref = rr_u64(common + RR_OFF_COMMON_ISDEAD);
            if (PL(ref) && rr_read(ref + RR_OFF_PRIM_VALUE, &flag, 1) && flag) p->dead = 1;
            ref = rr_u64(common + RR_OFF_COMMON_CROUCH);
            if (PL(ref) && rr_read(ref + RR_OFF_PRIM_VALUE, &flag, 1)) p->crouch = flag ? 1 : 0;
            {
                unsigned ksrc = 0;
                int64_t ko = 0, rv = 0, kd = 0;
                int kstate = knockout_classify(snap[i].obj, common, &ksrc, &ko, &rv, &kd);
                if (kstate >= 0) {
                    p->knocked = kstate > 0;
                    p->knocked_state = kstate;
                    p->knocked_src = ksrc;
                }
                p->ko_end = ko;
                p->rv_end = rv;
                p->kd_end = kd;
            }
        }
        /* Health feeds the aim and trigger filters as well as the bar: a corpse
         * reads zero and is filtered by the ignore-dead switch even when the
         * health column is hidden. */
        if (cfg->show_health || cfg->aim_enabled || cfg->trigger_enabled) {
            uint64_t private_data = PL(data) ? rr_u64(data + RR_OFF_DATA_PRIVATE) : 0;
            if (u_is(private_data, "BattleCharacterPrivateData")) {
                uint64_t health = rr_u64(private_data + RR_OFF_PRIVATE_HEALTH); int32_t value = -1;
                if (u_is(health, "IntData") && rr_read(health + RR_OFF_PRIM_VALUE, &value, sizeof value) &&
                    value >= 0 && value <= 10000) p->health = value;
            }
        }
        /* Keep the character-level handle as a fallback for local prediction
         * states that have not reached the replicated common data yet. */
        {
            uint64_t dead_data = rr_u64(snap[i].obj + RR_OFF_CHAR_ISDEAD);
            uint8_t is_dead = 0;
            if (PL(dead_data) && rr_read(dead_data + RR_OFF_PRIM_VALUE, &is_dead, 1) && is_dead)
                p->dead = 1;
        }
        p->armor = snap[i].armor;
        p->local = snap[i].local;
        p->is_npc = snap[i].is_npc;
        if (cfg->show_spread_visualizer && p->local == RR_LOCAL_CONFIRMED)
            snapshot_read_spread(snap[i].obj, p);
        p->hidden_in_object = snap[i].hidden_in_object;
        if (!p->local) {
            if(snap[i].in_party)p->relationships|=RR_REL_PARTY;
            if (local_clan[0] && strcmp(local_clan, snap[i].clan_tag) == 0)
                p->relationships |= RR_REL_CLAN;
            if (local_is_police && rr_role_category(snap[i].role) == RR_ROLE_COP)
                p->relationships |= RR_REL_POLICE;
        }
        p->inveh = snap[i].inveh;
        p->vehicle_id = snap[i].vehicle_id;
        snprintf(p->veh, sizeof(p->veh), "%s", snap[i].veh);
        snprintf(p->role, sizeof(p->role), "%s", snap[i].role);
        snprintf(p->weapon, sizeof(p->weapon), "%s", snap[i].weapon);
        snprintf(p->name, sizeof(p->name), "%s", snap[i].name);
        p->pos.x = f[0]; p->pos.y = f[1]; p->pos.z = f[2];
        p->rot_yaw = f[4];
        p->head = p->pos;
        /* A seated body is much shorter than the standing estimate; 1.75 m
         * puts the box through the vehicle roof when the rig is unavailable. */
        p->head.y += (p->crouch == 1) ? 1.05f : (p->inveh ? 1.45f : 1.75f);
        if(p->hidden_in_object)p->head=snap[i].hidden_anchor;

        /* Lead the replicated transform to the present. This runs before the
         * mesh override below, so a character whose rig was read successfully
         * keeps its rendered pose and is left untouched - only the markers
         * that actually fall back to the 20 Hz transform are corrected. */
        if (!p->hidden_in_object) {
            EX_SLOT* s = &g_ex[i];
            if (s->key != snap[i].obj) {
                s->key = snap[i].obj;
                s->raw = p->pos;
                s->vel = (RR_V3){0.0f, 0.0f, 0.0f};
                s->changed = pose_now;
            } else {
                if (p->pos.x != s->raw.x || p->pos.y != s->raw.y || p->pos.z != s->raw.z) {
                    DWORD dt = pose_now - s->changed;
                    if (dt >= 8 && dt <= 250) {
                        s->vel.x = (p->pos.x - s->raw.x) * 1000.0f / (float)dt;
                        s->vel.y = (p->pos.y - s->raw.y) * 1000.0f / (float)dt;
                        s->vel.z = (p->pos.z - s->raw.z) * 1000.0f / (float)dt;
                    } else {
                        s->vel = (RR_V3){0.0f, 0.0f, 0.0f};
                    }
                    s->raw = p->pos;
                    s->changed = pose_now;
                }
                DWORD lead = pose_now - s->changed;
                /* The vertical component is bounded separately: a replicated
                 * transform stepping over terrain (or a respawn/teleport) can
                 * produce a large Y velocity that the horizontal speed clamp
                 * never sees, which is what pushed distant fallback markers
                 * above the model while driving. The total lead is capped too,
                 * so one noisy sample cannot move a marker metres away. */
                float speed = sqrtf(s->vel.x * s->vel.x + s->vel.y * s->vel.y +
                                    s->vel.z * s->vel.z);
                if (lead >= 4 && lead <= 70 && speed >= 0.3f && speed <= 35.0f &&
                    fabsf(s->vel.y) <= 12.0f) {
                    float lead_s = (float)lead * 0.001f;
                    float lx = s->vel.x * lead_s, ly = s->vel.y * lead_s, lz = s->vel.z * lead_s;
                    float l2 = lx * lx + ly * ly + lz * lz;
                    if (l2 > 6.25f) {          /* 2.5 m ceiling */
                        float scale = 2.5f / sqrtf(l2);
                        lx *= scale; ly *= scale; lz *= scale;
                    }
                    p->pos.x += lx;
                    p->pos.y += ly;
                    p->pos.z += lz;
                    p->head = p->pos;
                    p->head.y += (p->crouch == 1) ? 1.05f : (p->inveh ? 1.45f : 1.75f);
                    replicated_lead_ms = lead;
                    ++ex_n;
                }
            }
            /* The replicated transform is the stable velocity source for aim:
             * rig bones are current, but a vehicle or a runner moves the whole
             * body and the raw transform still carries that motion at 20 Hz.
             * After a stop the last sample ages out instead of leading forever. */
            DWORD vel_age = pose_now - s->changed;
            float v2 = s->vel.x * s->vel.x + s->vel.y * s->vel.y + s->vel.z * s->vel.z;
            if (vel_age <= 100 && isfinite(v2) && v2 <= 40.0f * 40.0f) {
                /* The replicated transform normally changes every ~50 ms. If it
                 * goes quiet the body has stopped (or the stream stalled): fade
                 * the last velocity out instead of leading a parked target. */
                float keep = vel_age <= 60 ? 1.0f : (100.0f - (float)vel_age) / 40.0f;
                replicated_vel.x = s->vel.x * keep;
                replicated_vel.y = s->vel.y * keep;
                replicated_vel.z = s->vel.z * keep;
                replicated_vel_valid = 1;
            }
        }

        int mesh_ok=0;
        /* Seated players need the rendered rig just as much as standing ones:
         * the replicated transform trails the vehicle and a fixed-height head
         * estimate puts the box through the roof. The native slot checks in
         * build_mesh_bones() still reject a recycled rig. */
        if (!p->hidden_in_object && (cfg->enabled || cfg->aim_enabled) && snap[i].mesh_h) {
            /* A malformed or recycled rig must not suppress every ESP marker. */
            if (g_pose_diag_enabled && !p->local) ++g_pose_diag.attempts;
            __try { mesh_ok=build_mesh_bones(&snap[i],p,pose_now); }
            __except (EXCEPTION_EXECUTE_HANDLER) { mesh_ok=0; p->cham_valid=0; }
            if (g_pose_diag_enabled && !p->local) { if (mesh_ok) ++g_pose_diag.success; else ++g_pose_diag.failed; }
        }
        else if (g_pose_diag_enabled && !p->local && !p->hidden_in_object && !snap[i].mesh_h) ++g_pose_diag.missing_rig;
        if (!mesh_ok && !p->hidden_in_object && !p->local &&
            (cfg->enabled || cfg->show_skeleton || cfg->cham_on || cfg->aim_enabled)) {
            /* build_mesh_bones() recorded the lead-corrected root; compare
             * against the same value so a moving seated target is not treated
             * as a stale rig on every other frame. */
            mesh_ok = reuse_mesh_pose(&snap[i], m, p,
                                      p->inveh ? p->pos : sampled_pos, pose_now);
            if (g_pose_diag_enabled && mesh_ok) ++g_pose_diag.reused_mesh;
        }
        /* Skeleton TRS is only the fallback pose; when the rendered rig has
         * already published its joints, reading the whole skeleton array again
         * is pure per-frame cost and its result was overwritten anyway. */
        if (!mesh_ok && !p->hidden_in_object &&
            (cfg->show_skeleton || cfg->aim_enabled) && snap[i].skel) {
            int nb = build_bones(snap[i].skel, f[4], p->pos.x, p->pos.y, p->pos.z, p->bone);
            p->nbones = (nb > 0 && nb <= RR_MAX_BONES) ? nb : 0;
            if (p->nbones) memcpy(p->bone_group, g_skelcfg.group, sizeof(p->bone_group));
        }
        if (mesh_ok && !p->full_rig) {
            /* Anchor markers to the resolved rig for standing and seated players.
             * This keeps the head marker aligned with the displayed body instead of a
             * fixed-height estimate. build_mesh_bones() validates the pose before use.
             */
            p->pos.x=p->bone[0][0]; p->pos.y=p->bone[0][1]; p->pos.z=p->bone[0][2];
            p->head.x=p->bone[6][0]; p->head.y=p->bone[6][1]; p->head.z=p->bone[6][2];
        }
        /* Retain the last rendered pose through a brief read gap. */
        if (!p->hidden_in_object && (cfg->cham_on || cfg->aim_enabled) && !p->local && !p->cham_valid) {
            reuse_cham_pose(&snap[i], m, p, sampled_pos, pose_now);
            if (g_pose_diag_enabled && p->cham_valid) ++g_pose_diag.reused_cham;
        }
        p->vel = replicated_vel;
        p->vel_valid = replicated_vel_valid;
        /* The seven-joint fallback is built on the lead-corrected position;
         * a live rig pose is already current. Aim must not add the same lead
         * twice when it extrapolates this point. */
        p->lead_ms = mesh_ok ? 0u : replicated_lead_ms;
        p->valid = 1;
        written++;
    }

    written=apply_hide_signals(out,written,max,vehicle_world,hide_slots,nhide_slots,hide_slots_known,hide_snap,nhide);
    written = update_hide_guesses(out, written, max, vehicle_world, hide_snap, nhide, tnow);
    /* New inference slots are created by update_hide_guesses; associate their
       current account before they can survive a disconnect or slot reuse. */
    written=apply_hide_signals(out,written,max,vehicle_world,hide_slots,nhide_slots,hide_slots_known,hide_snap,nhide);
    for(int i=0;i<written;++i)if(out[i].hidden_in_object) {
        float dx=out[i].pos.x-camv.pos.x,dy=out[i].pos.y-camv.pos.y,dz=out[i].pos.z-camv.pos.z;
        out[i].dist=sqrtf(dx*dx+dy*dy+dz*dz);
    }

    const VEH_CHAM_POSE* poses = cfg->vehicle_chams && nv > 0 && vehicle_world == g_world
        ? sample_vehicle_poses(vsnap, nv, vehicle_generation, GetTickCount()) : NULL;
    for (int i = 0; i < nv && written < max && vehicle_world == g_world; ++i) {
        const VEH_CACHE* vehicle = &vsnap[i];
        RR_V3 pos;
        int cham_ok = poses && poses[i].valid;
        if (cham_ok) pos = (RR_V3){poses[i].matrix[3], poses[i].matrix[7], poses[i].matrix[11]};
        int marker_ok = 0;
#ifdef RR_PORT_DIAGNOSTICS
        if (!cham_ok && cfg->show_vehicles) {
            uint8_t head[0x18]; uint64_t klass; int32_t id;
            if (!rr_read(vehicle->obj, head, sizeof(head))) continue;
            memcpy(&klass, head, 8); memcpy(&id, head + 0x10, 4);
            if (klass != vehicle->klass || id != vehicle->id) continue;
            if (!rr_read(vehicle->tr + 0x38, &pos, sizeof(pos)) ||
                !(fabsf(pos.x) <= 500000 && fabsf(pos.y) <= 500000 && fabsf(pos.z) <= 500000)) continue;
            RR_V3 rendered;
            marker_ok = vehicle_marker_position(vehicle, &pos, &rendered);
            if (marker_ok) pos = rendered;
        } else
#endif
        if (!cham_ok && cfg->show_vehicle_markers) {
            uint8_t head[0x18]; uint64_t klass; int32_t id;
            if (!rr_read(vehicle->obj, head, sizeof head)) continue;
            memcpy(&klass, head, 8); memcpy(&id, head + 0x10, 4);
            if (klass != vehicle->klass || id != vehicle->id ||
                !rr_read(vehicle->tr + 0x38, &pos, sizeof pos) ||
                !isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z) ||
                fabsf(pos.x) > 500000 || fabsf(pos.y) > 500000 || fabsf(pos.z) > 500000) continue;
        } else if (!cham_ok) continue;
        RR_PLAYER* p = &out[written++];
        memset(p, 0, sizeof(*p));
        p->valid = 1; p->is_vehicle = vehicle->kind + 1; p->id = vehicle->id; p->addr = vehicle->obj;
        p->pos = p->head = pos;
        p->occupants=vehicle->occupants; p->occupants_known=vehicle->occupants_known; p->vehicle_rendered=marker_ok;
        p->vehicle_cham_valid = cham_ok;
        if (cham_ok) memcpy(p->vehicle_pose, poses[i].matrix, sizeof(p->vehicle_pose));
        snprintf(p->name, sizeof(p->name), "%s", vehicle->name);
        snprintf(p->role, sizeof(p->role), "%s", vehicle->role);
        p->vehicle_owner_known = vehicle->owner_known;
        p->vehicle_owner_public_id = vehicle->owner_public_id;
        snprintf(p->vehicle_owner_name, sizeof(p->vehicle_owner_name), "%s", vehicle->owner_name);
    }

#ifdef RR_PORT_DIAGNOSTICS
    /* Occupancy is partial: only characters present in the current roster can
     * be counted. An absent count does not imply the vehicle is empty. */
    for (int i = 0; i < written; ++i) if (out[i].is_vehicle && !out[i].occupants_known)
        for (int j = 0; j < written; ++j)
            if (!out[j].is_vehicle && !out[j].is_loot && out[j].inveh && out[j].vehicle_id == out[i].id)
                ++out[i].occupants;

#endif
    if (loot_world == g_world) for (int i = 0; i < nl && written < max; ++i) {
        const LOOT_CACHE* loot = &lsnap[i];
        RR_PLAYER* p = &out[written++];
        memset(p, 0, sizeof(*p));
        p->valid = 1;
        p->is_loot = loot->kind;
        p->loot_rarity = loot->rarity;
        p->loot_base_price=loot->base_price; p->loot_sell_price=loot->sell_price; p->loot_price_flags=loot->price_flags;
        p->id = loot->id;
        p->addr = loot->obj;
        p->pos = p->head = loot->pos;
        snprintf(p->name, sizeof(p->name), "%s", loot->name);
    }
    InterlockedExchange(&g_ex_count, ex_n);
    /* Sample the camera after entity reads so turning the view does not wait
     * behind the whole player/skeleton update. */
    int cam_ok = read_camera(&camv);
    if (cam) *cam = camv;
    if (cam_ok) for (int i = 0; i < written; ++i) {
        float dx = out[i].pos.x - camv.pos.x, dy = out[i].pos.y - camv.pos.y, dz = out[i].pos.z - camv.pos.z;
        out[i].dist = sqrtf(dx * dx + dy * dy + dz * dz);
    }

    int have_local = 0;
    for (int i = 0; i < written; i++) if (out[i].local) have_local = 1;
    if (!have_local) {
        int best = -1; float best_d = 1e30f;
        for (int i = 0; i < written; i++)
            if (!out[i].is_vehicle && !out[i].is_loot && out[i].dist > 0.0f && out[i].dist < best_d) { best_d = out[i].dist; best = i; }
        if (best >= 0 && best_d < 10.0f) out[best].local = RR_LOCAL_ESTIMATED;
    }
    return written;
}
typedef struct {
    uint64_t world, model;
    int period;
    int64_t server, simulated, player;
} FRAME_CLOCK;

static int read_frame_clock(FRAME_CLOCK* clock) {
    memset(clock, 0, sizeof(*clock));
    uint64_t world = (uint64_t)InterlockedCompareExchange64(&g_time_world, 0, 0);
    uint64_t model = (uint64_t)InterlockedCompareExchange64(&g_time_model, 0, 0);
    if (!world || world != g_world || !u_is(model, "TimeModel")) return 0;
    unsigned char fields[0x68];
    if (!rr_read(model + 0x10, fields, sizeof(fields))) return 0;
    uint64_t simulated, player;
    memcpy(&clock->period, fields, 4);
    memcpy(&simulated, fields + 0x50, 8);
    memcpy(&player, fields + 0x58, 8);
    memcpy(&clock->server, fields + 0x60, 8);
    if (clock->period < 1 || clock->period > 1000 ||
        !u_is(simulated, "SetNow") || !u_is(player, "SetNow") ||
        !rr_read(simulated + 0x10, &clock->simulated, 8) ||
        !rr_read(player + 0x10, &clock->player, 8) || world != g_world) return 0;
    clock->world = world;
    clock->model = model;
    InterlockedExchange(&g_tick_period, clock->period);
    return 1;
}

static int frame_clock_changed(const FRAME_CLOCK* a, const FRAME_CLOCK* b) {
    return a->world != b->world || a->model != b->model || a->period != b->period ||
           a->server != b->server || a->simulated != b->simulated || a->player != b->player;
}

/* Prone from geometry. A standing body puts the head about 1.7 m above the
 * feet, a crouched one about 1.2 m and a body on the ground below 0.6 m.
 *
 * Only resolved rig points are used. The seven-joint fallback stores a fixed
 * 1.75 m head estimate; feeding that estimate to the height test made every
 * upright target look prone once the old knocked check also matched the
 * wrong static enum item. For the seven-joint chain bone 0 is the validated
 * mesh foot point, while a full rig publishes its feet in p->pos. Seated
 * bodies are left unknown: a folded seat pose is not a prone pose, and a
 * knocked-out occupant is already caught by p->knocked. */
void rr_player_prone(RR_PLAYER* players, int count) {
    if (!players || count <= 0) return;
    if (count > RR_MAX_PLAYERS) count = RR_MAX_PLAYERS;
    for (int i = 0; i < count; ++i) {
        RR_PLAYER* p = &players[i];
        if (p->is_vehicle || p->is_loot) { p->prone = 0; continue; }
        /* An explicit knockout wins over the rig test. A knocked body can be
         * folded into a seat or a ragdoll whose head still reads upright. */
        if (p->knocked) { p->prone = 1; continue; }
        if (p->inveh || p->nbones <= 0) { p->prone = -1; continue; }
        const int hb = p->bone_group[0];
        if (hb < 0 || hb >= p->nbones) { p->prone = -1; continue; }
        const float feet_y = p->full_rig ? p->pos.y : p->bone[0][1];
        p->prone = rr_prone_from_span(p->bone[hb][1], feet_y);
    }
}

int game_snapshot(RR_PLAYER* out, int max, RR_CAMERA* cam) {
    static FRAME_CLOCK previous;
    FRAME_CLOCK before, after;
    int have_clock = read_frame_clock(&before);
    g_pose_clock_changed = have_clock && frame_clock_changed(&before, &previous);
    int count = snapshot_read(out, max, cam);
    /* A boundary can split entity and camera reads. Retry once with fresh rigs.
       The external reader cannot make Unity's transform writes atomic. */
    if (have_clock && read_frame_clock(&after)) {
        if (frame_clock_changed(&before, &after)) {
            g_pose_clock_changed = 1;
            count = snapshot_read(out, max, cam);
        }
        previous = after;
    } else {
        memset(&previous, 0, sizeof(previous));
        InterlockedExchange(&g_tick_period, 0);
    }
    g_pose_clock_changed = 0;
    /* Derived stance, after the pose is final. Kept out of snapshot_read so the
     * retry path cannot leave half the roster with a stale value. */
    rr_player_prone(out, count);
    return count;
}

/* Project. */

int game_w2s(const RR_CAMERA* cam, const RR_V3* world, int w, int h,
             float* sx, float* sy) {
    if (!cam || !cam->valid || !world) return 0;

    float fx = cam->fwd.x, fy = cam->fwd.y, fz = cam->fwd.z;
    float fl = sqrtf(fx * fx + fy * fy + fz * fz);
    if (fl < 1e-6f) return 0;
    fx /= fl; fy /= fl; fz /= fl;

    /* Prefer the camera's own basis (+0x48 right, +0x54 up): deriving it from
     * world up ignores camera roll and skews markers when the view tilts. */
    float rx = cam->right.x, ry = cam->right.y, rz = cam->right.z;
    float rl = sqrtf(rx * rx + ry * ry + rz * rz);
    float vx = cam->up.x, vy = cam->up.y, vz = cam->up.z;
    float vl = sqrtf(vx * vx + vy * vy + vz * vz);
    if (rl < 0.5f || rl > 1.5f || vl < 0.5f || vl > 1.5f) {
        const float ux = 0.0f, uy = 1.0f, uz = 0.0f;
        rx = uy * fz - uz * fy;
        ry = uz * fx - ux * fz;
        rz = ux * fy - uy * fx;
        rl = sqrtf(rx * rx + ry * ry + rz * rz);
        if (rl < 1e-4f) { rx = 1.0f; ry = 0.0f; rz = 0.0f; rl = 1.0f; }
        vx = fy * rz - fz * ry;
        vy = fz * rx - fx * rz;
        vz = fx * ry - fy * rx;
        vl = sqrtf(vx * vx + vy * vy + vz * vz);
        if (vl < 1e-4f) vl = 1.0f;
    }
    rx /= rl; ry /= rl; rz /= rl;
    vx /= vl; vy /= vl; vz /= vl;

    float dx = world->x - cam->pos.x;
    float dy = world->y - cam->pos.y;
    float dz = world->z - cam->pos.z;
    float cx = dx * rx + dy * ry + dz * rz;
    float cy = dx * vx + dy * vy + dz * vz;
    float cz = dx * fx + dy * fy + dz * fz;

    if (cz <= 0.05f) return 0;

    float aspect = (h > 0) ? (float)w / (float)h : 1.7778f;
    float tan_half = tanf(cam->fov * 3.14159265f / 360.0f);
    /* Lens shift is a physical-camera gate offset and this rig leaves it at
     * zero; the reference projection ignores it, so do the same instead of
     * risking a sign error on an unused field. */
    float ndc_x = (cx / cz) / (tan_half * aspect);
    float ndc_y = (cy / cz) / tan_half;

    if (sx) *sx = (ndc_x * 0.5f + 0.5f) * (float)w;
    if (sy) *sy = (0.5f - ndc_y * 0.5f) * (float)h;
    return (ndc_x > -1.2f && ndc_x < 1.2f && ndc_y > -1.2f && ndc_y < 1.2f) ? 1 : 0;
}

/* Normalize the camera and compute the lens once per mesh projection
 * batch instead of repeating square roots and tanf for every vertex.
 */
void game_w2s_many(const RR_CAMERA* cam, const RR_V3* world, int count, int w, int h, float* xy) {
    if (!world || !xy || count<=0) return;
    for (int i=0;i<count;++i) xy[i*2]=xy[i*2+1]=NAN;
    if (!cam || !cam->valid || w<=0 || h<=0) return;
    float fx=cam->fwd.x,fy=cam->fwd.y,fz=cam->fwd.z;
    float fl=sqrtf(fx*fx+fy*fy+fz*fz); if (fl<1e-6f || !isfinite(fl)) return;
    fx/=fl;fy/=fl;fz/=fl;
    float rx=cam->right.x,ry=cam->right.y,rz=cam->right.z,rl=sqrtf(rx*rx+ry*ry+rz*rz);
    float ux=cam->up.x,uy=cam->up.y,uz=cam->up.z,ul=sqrtf(ux*ux+uy*uy+uz*uz);
    if (rl<0.5f || rl>1.5f || ul<0.5f || ul>1.5f) {
        rx=fz;ry=0;rz=-fx;rl=sqrtf(rx*rx+rz*rz);
        if (rl<1e-4f) { rx=1;ry=rz=0;rl=1; }
        ux=fy*rz-fz*ry;uy=fz*rx-fx*rz;uz=fx*ry-fy*rx;
        ul=sqrtf(ux*ux+uy*uy+uz*uz);if(ul<1e-4f)ul=1;
    }
    rx/=rl;ry/=rl;rz/=rl;ux/=ul;uy/=ul;uz/=ul;
    float t=tanf(cam->fov*3.14159265f/360.0f);
    if (!isfinite(t) || fabsf(t)<1e-6f) return;
    float px=(float)h*0.5f/t,py=px;
    for (int i=0;i<count;++i) {
        float dx=world[i].x-cam->pos.x,dy=world[i].y-cam->pos.y,dz=world[i].z-cam->pos.z;
        float depth=dx*fx+dy*fy+dz*fz;
        if (!isfinite(depth) || depth<=0.05f) continue;
        float x=(dx*rx+dy*ry+dz*rz)/depth, y=(dx*ux+dy*uy+dz*uz)/depth;
        if (isfinite(x) && isfinite(y)) {
            xy[2*i]=w*0.5f+x*px;
            xy[2*i+1]=h*0.5f-y*py;
        }
    }
}























































/* ---- rig table access for the in-process renderer ------------------------ */

/* The generated bone table is compiled into this file only. The payload needs
 * three facts about a joint and nothing else, so it asks for them here instead
 * of pulling the model header in a second time. */
int rr_bone_count(void) {
    return RR_CHAM_BONES;
}

int rr_bone_parent(int bone) {
    if (bone < 0 || bone >= RR_CHAM_BONES) return -1;
    return rr_cham_bones[bone].parent;
}

int rr_bone_drawable(int bone) {
    return rr_rig_is_skeleton_joint(bone);
}