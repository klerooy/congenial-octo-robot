/* rr_game.h - Snapshot types and reader API for ROB RUN.
 *
 * rr_game.c resolves world and camera objects, publishes a validated roster,
 * and samples positions, rigs and world markers. The renderer and aim worker
 * consume caller-owned snapshots instead of traversing live objects themselves.
 *
 * Managed field offsets are in robrun_offsets.h and robrun_sdk_offsets.h.
 * Native Unity layouts and generic payload offsets are separate assumptions
 * that must be checked when the game build changes. Cached heap addresses
 * are hints that require validation in the current process.
 */
#ifndef RR_GAME_H
#define RR_GAME_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include "rr_cham_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RR_MAX_PLAYERS 320
#define RR_NAME_MAX    40

typedef struct { float x, y, z; } RR_V3;
typedef struct { float x, y, z, w; } RR_Q4;

#define RR_MAX_BONES RR_CHAM_BONES
enum { RR_REL_CLAN = 1, RR_REL_POLICE = 2, RR_REL_PARTY = 4 };
enum { RR_LOOT_PRICE_BASE=1, RR_LOOT_PRICE_NPC=2 };

enum { RR_LOCAL_CONFIRMED = 1, RR_LOCAL_ESTIMATED = 2 };

enum { RR_ROLE_UNKNOWN, RR_ROLE_COP, RR_ROLE_ROBBER, RR_ROLE_CIVILIAN, RR_ROLE_PRISONER, RR_ROLE_NPC };

static inline int rr_role_category(const char* role) {
    if (!role) return RR_ROLE_UNKNOWN;
    if (!strcmp(role, "cop") || !strcmp(role, "police")) return RR_ROLE_COP;
    if (!strcmp(role, "robber") || !strcmp(role, "bandit") || !strcmp(role, "criminal")) return RR_ROLE_ROBBER;
    if (!strcmp(role, "civilian") || !strcmp(role, "citizen") ||
        !strcmp(role, "settler") || !strcmp(role, "hubber")) return RR_ROLE_CIVILIAN;
    if (!strcmp(role,"prisoner") || !strcmp(role,"inmate") || !strcmp(role,"convict")) return RR_ROLE_PRISONER;
    if (!strcmp(role,"npc") || !strcmp(role,"bot")) return RR_ROLE_NPC;
    return RR_ROLE_UNKNOWN;
}

static inline int rr_category_allowed(const char* role, int cops, int robbers, int civilians, int prisoners, int npcs) {
    switch (rr_role_category(role)) {
        case RR_ROLE_COP: return cops;
        case RR_ROLE_ROBBER: return robbers;
        case RR_ROLE_CIVILIAN: return civilians;
        case RR_ROLE_PRISONER: return prisoners;
        case RR_ROLE_NPC: return npcs;
        default: return 1;
    }
}

/* BattleModel.WorldEntitiesModel: fallback when the primary link
 * (BattleEntitiesModel + RR_OFF_BATTLE_WORLD) is not populated yet. The
 * generated headers do not carry this field, so keep it in sync with the
 * dump: the 2026-11-12 build moved it from 0x510 to 0x518. */
#define RR_OFF_BATTLE_WORLD_B 0x518u

/* A player in both groups must pass both switches. */
static inline int rr_relationship_allowed(unsigned flags, int clan, int police, int party) {
    unsigned allowed = (clan ? RR_REL_CLAN : 0) | (police ? RR_REL_POLICE : 0) | (party ? RR_REL_PARTY : 0);
    return (flags & ~allowed) == 0;
}

/* Classify a resolved head-to-feet span. Only real rig points may be passed:
 * the head estimate built from the replicated transform cannot prove that a
 * body is flat. Returns 1 for a body on the ground, 0 for an upright one and
 * -1 when the span is unusable. The stance is presentation data now; the aim
 * and trigger filters use the replicated down state instead, so a car-hit
 * ragdoll stays targetable. A crouched body stays well above the 0.55 m
 * limit, so crouching is not shown as lying down. */
static inline int rr_prone_from_span(float head_y, float feet_y) {
    if (!isfinite(head_y) || !isfinite(feet_y)) return -1;
    const float span = head_y - feet_y;
    if (span <= 0.05f || span > 3.0f) return -1;
    return span < 0.55f ? 1 : 0;
}

/* Evidence behind RR_PLAYER.knocked. The first four bits are the positive
 * down sources; the timestamp bits record which replicated timer was in its
 * window. RR_DOWN_SRC_KNOCKDOWN_TS is the knockdown/ragdoll window and makes
 * a body a down target exactly like the knockout window (a body on the ground
 * is what "ignore downed players" means). */
#define RR_DOWN_SRC_PHASE_ID       0x01u
#define RR_DOWN_SRC_PHASE_INDEX    0x02u
#define RR_DOWN_SRC_MODEL          0x04u
#define RR_DOWN_SRC_KO_TS          0x08u
#define RR_DOWN_SRC_REVIVE_TS      0x10u
#define RR_DOWN_SRC_KNOCKDOWN_TS   0x20u
#define RR_DOWN_SRC_ANIM           0x40u

typedef struct RR_PLAYER {
    float    bone[RR_MAX_BONES][3];  /* reconstructed skeleton joints, world space */
    int      nbones;
    int      bone_group[4];          /* head, neck, chest and pelvis indices */
    int      mesh_bones;             /* joints use live mesh transforms */
    int      full_rig;               /* renderer-order palette; unavailable optional joints are NaN */
    int      cham_valid;             /* skinned shared-body matrices available */
    uint32_t cham_sample_at;         /* timeGetTime of last complete pose */
    uint64_t cham_rig;               /* identity of the mapped rig's root */
    float    cham_skin[RR_CHAM_BONES][12];
    int      inveh;                  /* seated in a vehicle (entity id valid) */
    int      vehicle_id;             /* replicated vehicle entity ID, or -1  */
    int      occupants;              /* players observed in this vehicle     */
    int      occupants_known;        /* seat data supplied the count          */
    int64_t  vehicle_owner_public_id; /* zero only when confirmed empty */
    int      vehicle_owner_known;
    char     vehicle_owner_name[RR_NAME_MAX];
    int      vehicle_rendered;       /* position came from the live marker     */
    int      vehicle_cham_valid;     /* vehicle pose available for its hull */
    float    vehicle_pose[12];       /* vehicle pivot to world, row-major 3x4 */
    char     veh[20];                /* vehicle type name when seated        */
    uint64_t addr;                 /* BattleCharacterModel*                 */
    int32_t  id;
    RR_V3    pos;                  /* feet                                  */
    RR_V3    head;                 /* Resolved head joint or estimated head position. */
    RR_V3    vel;                  /* replicated root velocity, metres/second */
    int      vel_valid;            /* vel is recent enough to lead with       */
    unsigned lead_ms;              /* ms already added to pos/head above      */
    float    dist;                 /* metres from the camera                */
    float    rot_yaw;              /* yaw, degrees                          */
    int      dead;
    int      local;                /* RR_LOCAL_* or zero for a remote player */
    unsigned relationships;        /* RR_REL_* relative to the local player  */
    int      valid;
    int      hidden_in_object;    /* 1 confirmed, 2 inferred from last sighting */
    int      is_vehicle;           /* 1 car, 2 helicopter, never a player target */
    int      is_loot;              /* 1 loose, 2 node, 3 container, 4 door, 5 dropped, 6 vehicle loot */
    int      loot_base_price, loot_sell_price;
    unsigned loot_price_flags;
    int      loot_rarity;          /* 0 none, 1 common .. 6 exotic; -1 unknown */
    int      health;               /* -1 unavailable; otherwise raw replicated value */
    int      is_npc;
    int      armor;                /* -1 unknown, 0 none, 1 has armour       */
    int      crouch;               /* -1 unknown, 0 standing, 1 crouched     */
    int      prone;                /* 1 = rig is flat (observational only)  */
    int      knocked;              /* 1 = a replicated down state is active */
    unsigned knocked_src;          /* RR_DOWN_SRC_* evidence behind knocked */
    int      knocked_state;        /* -1 unknown, 0 not down, 1 down        */
    int64_t  ko_end, rv_end, kd_end; /* raw replicated end timestamps (ms)  */
    char     role[20];             /* PlayerRoleDescription.Name            */
    char     weapon[20];           /* WeaponDescription.Name (dp9_m1, ...)   */
    char     name[RR_NAME_MAX];
    float    spread_value;
    float    spread_move, spread_air; /* FakeSpread movement/airborne penalties */
    int      has_spread_data;
    int      has_fake_spread_data;
    /* Where the two cone carriers were read from. The aim worker closes the
     * cone at the source by writing here; zero means the chain did not resolve
     * and the pass leaves that carrier alone. */
    uint64_t spread_addr;          /* FloatData value behind WeaponSpread       */
    uint64_t fake_spread_addr;     /* PlayerFakeSpreadModel.Spread, Air, Move   */
} RR_PLAYER;

typedef struct RR_CAMERA {
    RR_V3 pos;
    RR_Q4 rot;                     /* x,y,z,w                               */
    RR_V3 fwd;
    RR_V3 right, up;               /* model-space basis (+0x48 / +0x54)     */
    float fov;                     /* degrees                               */
    int   valid;
    uint64_t model_source;         /* camera model used for this snapshot   */
    /* Projection detail. The rendered image comes from the Cinemachine output
     * camera, so a valid brain state supplies the pose and the lens; the
     * BattleCameraModel fields stay available as the fallback and as the
     * reference the diagnostic compares against. */
    float lens_shift_x, lens_shift_y;   /* Cinemachine LensSettings.LensShift */
    float dutch;                        /* LensSettings.Dutch, degrees        */
    int   gate_fit, sensor_w, sensor_h; /* GateFit / sensor size, diag only   */
    int   pose_source;             /* 0 = camera model, 1 = brain state     */
    int   fov_source;              /* 0 = fallback, 1 = Cinemachine lens    */
    int   brain_err;               /* last read_brain_camera failure code   */
    float model_fov;               /* FOV that the model path would use     */
    float brain_pos_delta;         /* metres between brain and model poses  */
    float brain_angle_delta;       /* degrees between brain and model fwd   */
    RR_V3 model_pos;               /* model-path pose, diagnostic only      */
    RR_V3 model_fwd, model_right, model_up;
} RR_CAMERA;

/* Resolve the module, classes and current instances; start background
 * discovery if needed. Return 1 when the initial scan finds characters.
 */
int  game_init(void);
/* 1 = never create a thread: every worker runs on the caller's thread and
 * discovery is driven by game_pump(). Required inside an anti-cheat protected
 * process, where a new thread terminates it. */
void rr_set_no_threads(int on);
/* One discovery pass. Call from a thread the game already runs, between frames. */
void game_pump(void);

/* Per-thread scratch for a manually mapped image: fiber local storage, so the
 * image needs no TLS index and the loader never has to build a block for it.
 * rr_td_init is called once from DllMain; rr_td_ok is the per-thread read
 * status the transport records. */
void rr_td_init(void);
int* rr_td_ok(void);
/* Read-only diagnostic for the optional UnityEntry discovery path. */
int game_entry_probe(uint64_t* world, uint64_t* battle, uint64_t* camera);
void game_gom_diag(FILE* out);
void game_chain_diag(FILE* out);
void game_gom_list_diag(FILE* out);
void game_objlist_diag(FILE* out);
typedef struct {
    unsigned attempts, success, failed, reused_mesh, reused_cham, missing_rig, held_spikes;
    unsigned quat_samples, neck_reversals, left_reversals, right_reversals;
    unsigned pair_samples, pair_changes;
    unsigned both_arms_rest, rest_reversions;
    unsigned rotation_run_return[6];
    unsigned mapping_joints, mapping_ambiguous;
    unsigned ambiguous_by_bone[RR_CHAM_BONES];
    unsigned named_joints, mismatched_joints, mismatch_by_bone[RR_CHAM_BONES];
    unsigned change_mask[8];
    unsigned standing_samples, seated_samples, seated_holds, seated_root_bypass;
    unsigned arm_branch_holds[2];
} RR_POSE_DIAG;
void game_pose_diag_enable(void);
RR_POSE_DIAG game_pose_diag_results(void);
int game_pose_diag_init(uint64_t world_hint);

/* Explicit recalibration (menu / --probe). */
int  game_calibrate(void);

/* Fill out[] with at most max snapshot entries and *cam with the view.
 * Entries can represent players or enabled world markers. Return the entry
 * count. The caller owns the output buffers; cache publication uses a lock.
 */
int  game_snapshot(RR_PLAYER* out, int max, RR_CAMERA* cam);
int  game_refresh_render_camera(RR_CAMERA* cam);
/* Camera lock: point the game's own rotation input and the Cinemachine camera
 * at a world point. Returns 0 when the current GameAssembly image does not
 * match the verified camera-hook build; the caller then keeps the mouse path. */
int  game_cam_track(const RR_CAMERA* cam, uint64_t target_id, RR_V3 target,
                    int smooth, int max_dps);
void game_cam_clear(void);
/* 0 = not attempted yet, 1 = push hook installed, 2 = installed and applied,
 * -1 = image mismatch. */
int  game_cam_hook_state(void);
/* Silent-aim shot hook: redirects the one get_Direction call that feeds a
 * shot packet. Returns 1 once the relay is in place. State follows the camera
 * convention: 0 untried, 1 installed, 2 installed and applied, -1 failed. */
int  game_silent_hook_install(void);
int  game_silent_hook_state(void);
/* Opt in to relocating calls inside GameAssembly (camera lock, silent aim).
 * Default off: ESP and the mouse aim path need no code patch at all. */
void game_allow_code_patches(int on);
int  game_discovery_active(void);
#ifdef RR_PORT_DIAGNOSTICS
int  game_is_aiming(void);
int  game_shot_event(void);
#endif

/* Human-readable state for the overlay footer and the probe. */
void game_status(char* out, size_t n);

/* --offsets support: dump one class's Il2CppClass.fields table (name and
 * instance offset per field) and report the module RVA of its static-storage
 * pointer. Both resolve the class at runtime, so they work when a static dump
 * cannot locate the metadata registration. */
int game_dump_class(const char* name, FILE* out);
int game_dump_static(const char* name, FILE* out);

/* --methoda: dump a class's method table with the runtime address of each
 * entry. The table offset is discovered by validating entries (the pointer has
 * to land inside the loaded GameAssembly image and carry a printable name), so
 * the walk does not depend on a hardcoded Il2CppClass layout. filter is an
 * optional case-insensitive substring on the method name.
 * Returns the number of methods printed. */
int game_dump_methods(const char* name, const char* filter, FILE* out);

/* --ilnew / --ilinvoke support: the live Il2CppClass for a type name, and the
 * MethodInfo* for a named method (occurrence selects among overloads, 0-based).
 * Both return 0 when the class or method is not found. */
uint64_t game_class_addr(const char* name);
uint64_t game_find_method(uint64_t klass, const char* name, int occurrence);

/* --sigscan: byte pattern with ?? wildcards against the loaded GameAssembly
 * image, printed as absolute address and module RVA. Returns the hit count. */
int game_sigscan(const char* pattern, FILE* out);

/* Loot vacuum, driven from the addresses game_snapshot's loot entries were
 * validated against.
 *
 *   mode 0 = move each loot position onto the local player (proximity pickup)
 *   mode 1 = set the entry's taken / empty flag
 *   apply 0 = resolve and count only, writing nothing
 *
 * Returns the number of cached entries considered, and reports how many were
 * writable (or would be, with apply 0) and how many were skipped because the
 * cache had aged out. `local_pos_out` may be NULL; it receives the position
 * mode 0 would move loot to (zero when the local player is unknown).
 *
 * Server authority is not modelled here: this changes the client's copy of the
 * loot state, and whether the server accepts any of it depends on the game. */
int  rr_loot_vacuum(int mode, int apply, RR_V3* local_pos_out,
                    int* out_ok, int* out_skipped);

/* Auto-loot driver over every published cache (nodes, loose loot, cash nodes,
 * dropped and vehicle loot). mode 0 moves each entry within max_cm onto the
 * local player so the client's proximity pickup fires; mode 1 sets the node's
 * taken / empty flag. apply 0 counts without writing. Returns the number of
 * entries the pass walked. Same client-side authority caveat as the vacuum. */
int  rr_loot_auto(int mode, int apply, int max_cm, int* out_ok, int* out_skipped);

/* Client-side loot reveal fast-forward. Skips the per-cell scan/shine
 * animation by completing the one cell the reveal model points at, so the
 * game advances the pointer at frame rate instead of animation rate. Reads
 * BR_Config.insta_loot; returns 1 on the frame a cell is completed. */
int  rr_loot_insta_tick(void);

/* World-space -> screen. Uses the camera basis, Unity's left-handed +Z
 * forward convention, vertical FOV in degrees. 1 = on screen. */
int  game_w2s(const RR_CAMERA* cam, const RR_V3* world, int w, int h,
              float* sx, float* sy);
void game_w2s_many(const RR_CAMERA* cam, const RR_V3* world, int count, int w, int h, float* xy);

/* Rig table access: joint count, parent index, and whether the joint belongs in
 * a body skeleton (attachment helpers and facial joints are filtered out). */
int  rr_bone_count(void);
int  rr_bone_parent(int bone);
int  rr_bone_drawable(int bone);

/* One resolved loot entry, addresses included.
 *
 * These are the objects the ESP itself followed to obtain the name it draws, so
 * dumping them shows what the game actually holds - not a re-resolution that
 * might land somewhere else. `obj` is the node (LootNodeModel), `desc` its
 * description (LocationLootNodeDescription), `loot` the loot description the
 * description's delegate produces, and `inv` the InventoryItemDescription whose
 * name field is the "cash_1" string. */
typedef struct RR_LOOT_ENT {
    uint64_t obj, desc, loot, inv;
    uint64_t pos_addr, flag_addr;
    int32_t  id;
    int      kind, rarity;
    RR_V3    pos;
    char     name[64];
} RR_LOOT_ENT;

/* Copy the published loot cache. Returns the number of entries (0 when the
 * discovery worker has not published anything yet - call game_init() first and
 * poll, the lists appear only once the area is streamed in). */
int rr_loot_snapshot(RR_LOOT_ENT* out, int max);

/* What the loot refresh saw, so "no nodes" can be told apart from "the
 * dictionary is empty" and "the world is wrong". */
typedef struct RR_LOOT_DEBUG {
    uint64_t world;          /* WorldEntitiesModel the cache was built against */
    uint64_t dict_nodes;     /* world+0xB0 - LootNodeModel entries             */
    uint64_t dict_loose;     /* world+0xA0 - RandomLootObjectModel entries     */
    int entries_nodes;       /* its _count, -1 when unreadable                 */
    int entries_loose;
    int cached;              /* entries that survived validation              */
    /* Drop counts distinguish an observed empty/taken node from an invalid
     * read or chain. Invalid reads do not establish that loot is absent.
     */
    int nodes_seen, nodes_empty, nodes_bad;
    int loose_seen, loose_empty, loose_bad;
} RR_LOOT_DEBUG;

/* Rebuild the loot cache on the calling thread.
 *
 * cache_loot() is otherwise reached only from the discovery worker's 2-second
 * timer and only when the overlay's show_loot / show_loot_nodes flags are set,
 * so a diagnostic process can wait forever for a list it never asked for. This
 * drives it directly. Returns the number of published entries. */
int rr_loot_refresh(RR_LOOT_DEBUG* dbg);

/* Address of the local player's BattleCharacterModel, 0 until the roster is
 * published. */
uint64_t rr_local_player(void);

/* Forget every anchor that belongs to the process we were attached to. Call
 * after re-attaching to a relaunched game, before game_init(). */
void game_reattach_reset(void);

/* Offsets discovered at runtime (exposed for the probe printout). */int  game_prim_offset(void);
int  game_dict_offset(void);
int  game_instance_mode(void);
uint64_t game_world_addr(void);
void game_scene_debug(uint64_t* battle, uint64_t* updater, int* scanning);
uint64_t game_lens_debug(void);

#ifdef __cplusplus
}
#endif
void rr_player_prone(RR_PLAYER* players, int count);
#endif /* RR_GAME_H */







