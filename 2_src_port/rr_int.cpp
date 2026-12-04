/* rr_int.cpp - in-process payload for ROB RUN.
 *
 * Loaded by the import-table trampoline (rr_map.c). Once inside, the module
 * reads the game through the same reader layer the external overlay uses
 * (rr_game.c) and draws with Direct2D on the game's own swapchain, hooked at
 * Present. No window, no second device, no overlay surface: the game's
 * backbuffer is the canvas.
 *
 *   DllMain      -> starts one worker thread, returns
 *   worker       -> own pid, transport, game_init(), config, hotkeys, heartbeat
 *   Present hook -> menu input -> snapshot -> aim tick -> draw -> original
 *
 * Interaction: F1 opens the in-process menu (rows: ESP, boxes, names, skeleton,
 * health, distance, range, aim, aim key, visible only, FOV, smoothing, bone,
 * aim range, humanize, humanize strength/speed, random bones, bone interval,
 * nearest target, nearest body part, trigger, trigger key, radar, radar range,
 * radar loot, loot markers,
 * cash nodes, containers, doors, dropped loot, vehicle loot, prices, auto loot,
 * loot range, interact key). The menu is drawn by this module on the game's
 * own swapchain, so nothing external has to run. Insert (45) is the master
 * switch for the whole overlay.
 *
 * Configuration: %LOCALAPPDATA%\RobRun\rr_int.ini, written on every menu change
 * and read once at load.
 *   esp=1 names=1 boxes=1 distance=1 health=1 skeleton=1 max_dist=60000
 *   aim=1 aim_key=6 aim_fov=150 aim_smooth=30 aim_bone=2 aim_dist=150
 *   aim_nearest_target=0 aim_nearest_body=0
 *   trigger=0 trigger_key=0 trigger_delay=80
 *   radar=1 radar_range=120 radar_loot=1
 *   loot=1 loot_nodes=1 containers=1 doors=0 dropped=1 vehicle_loot=1 prices=1
 *   autoloot=1 autoloot_range=12 autoloot_key=69
 *   insert_key=45 menu_key=112
 *
 * Log: %LOCALAPPDATA%\RobRun\rr_int.log
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

#include <d3d11.h>
#include <dxgi.h>
#include <dxgi1_2.h>   /* DXGI_PRESENT_PARAMETERS, IDXGISwapChain1::Present1 */
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>

#include "rr_mem.h"
#include "rr_game.h"
#include "rr_aim.h"
#include "rr_los.h"
#include "rr_esp_style.h"
#include "menu_bridge.h"
#include "rr_input_gate.h"

#define RR_INT_LOG_NAME "rr_int.log"
#define RR_INT_INI_NAME "rr_int.ini"

/* Artifacts live under %LOCALAPPDATA%\RobRun. C:\Users\Public is readable by
 * every process on the box, and a file named rr_int.log in it names the tool.
 * Built with Win32 only: raw_mark runs before the CRT has per-thread data, so
 * getenv and _snprintf_s are not available there. */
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

/* ---- logging ------------------------------------------------------------- */

static CRITICAL_SECTION g_log_cs;
static int g_log_ready = 0;

static HINSTANCE g_hinst;
/* SizeOfImage, read once from the header page while it is still intact. The
 * mapper removes that page after DllMain, so this is the only record of the
 * image's span and the sweep needs it to leave its own globals alone once the
 * image is split into separately protected regions. */
static unsigned long long g_self_span;

static void ilog(const char* fmt, ...) {
    FILE* f;
    va_list ap;
    SYSTEMTIME st;
    char line[1024];
    char path[512];
    int n;

    if (!g_log_ready) return;
    GetLocalTime(&st);
    n = _snprintf_s(line, sizeof line, _TRUNCATE, "%02u:%02u:%02u.%03u t%u ",
                   st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                   (unsigned)GetCurrentThreadId());
    if (n > 0) {
        va_start(ap, fmt);
        _vsnprintf_s(line + n, sizeof line - (size_t)n, _TRUNCATE, fmt, ap);
        va_end(ap);
    }
    EnterCriticalSection(&g_log_cs);
    artifact_path(RR_INT_LOG_NAME, path, sizeof path);
    f = fopen(path, "a");
    if (f) {
        fputs(line, f);
        fputc('\n', f);
        fclose(f);
    }
    LeaveCriticalSection(&g_log_cs);
}

/* ---- config -------------------------------------------------------------- */

/* Interaction model: F1 opens the in-process menu, the menu edits this struct,
 * and this struct is the single source the renderer and the reader layer read
 * from. Every change is written back to the ini, so the next launch starts
 * where the last one stopped. Insert stays the master switch for the overlay. */
typedef struct {
    int esp, names, boxes, distance, health, skeleton;
    int fov_circle;    /* aim ring: drawn here and mapped to aa_show_fov */
    int insert_key, menu_key;
    int max_dist;      /* centimetres, as the overlay menu stores them */
    int aim, aim_key, aim_fov, aim_smooth, aim_bone, aim_dist, aim_fire;
    /* Humanization and bone randomization. Both are opt-in; the strength and
     * speed sliders keep their values while the switch is off. */
    int aim_humanize, aim_humanize_strength, aim_humanize_speed;
    int aim_bone_random, aim_bone_interval;
    /* Only-visible switch for both aim and trigger. The LOS worker is linked
     * into this payload and pumped from Present. */
    int aim_los;
    /* Target choice. Nearest target ignores the crosshair distance and picks
     * the closest body; nearest body picks the joint closest to the crosshair
     * inside the FOV instead of the fixed bone group. */
    int aim_nearest_target, aim_nearest_body;
    int trigger, trigger_key, trigger_delay, trigger_fov, trigger_head;
    /* World markers and radar. Each loot switch maps onto the reader layer's
     * BR_Config flag of the same name, so the caches only fill for the kinds
     * that are actually drawn. */
    int radar, radar_range, radar_loot;
    int loot, loot_nodes, containers, doors, dropped, vehicle_loot, prices;
    /* Auto-loot: the vacuum write runs on a timer, and the interact key is held
     * while a container or a body is in reach so the game opens it itself. */
    int autoloot, autoloot_range, autoloot_key;
    /* Insta loot: complete the reveal one cell per frame so a container opens
     * with the whole grid already visible. Client-side, no animation wait. */
    int insta_loot;
    int ign_dead, ign_prone, ign_party, ign_clan, ign_civilian;
    /* Top-left of the panel in surface pixels; -1 keeps it centred. The panel
     * is dragged by its title strip, so the position is a setting like any
     * other and survives a restart. */
    int menu_x, menu_y;
    /* 1 = camera lock, 0 = mouse steering. Kept in the ini; the camera path
     * falls back to mouse automatically when the hook is unavailable. */
    int aim_mode;
    /* Legit mode: reaction window on a new target, a bounded camera turn rate
     * and line-of-sight acquisition. */
    int aim_legit;
    /* Presentation and filter settings used by the six-page menu. They mirror
     * the shared schema: the panel paints them, cfg_apply publishes them, and
     * cfg_save keeps them for the next launch. */
    int show_self, show_clan, show_party, show_police, show_npcs;
    int show_cops, show_robbers, show_civilians, show_prisoners;
    int show_head, show_armor, show_weapon, esp_weapon_icon, esp_weapon_mk;
    int esp_role_label, show_crouch;
    int skel_dist, esp_text_dist, line_w;
    int cham_on, vehicle_chams, vehicle_markers, vehicle_occupants, vehicle_owner;
    int radar_world;
    int price_source;
    int loot_tiers[7];
    int show_spread;
    int trigger_los;
    int ign_police, trig_ign_clan, trig_ign_party, trig_ign_police;
    /* Silent aim bends the outgoing shot instead of steering the view.
     * silent_head is the per-shot head chance; the remainder goes to the
     * chest, so the two modes can be enabled independently. The redirect
     * follows the Aimbot tab's hold key, FOV and range; silent_fire_ms is the
     * automatic fire interval while that key is held. */
    int silent, silent_head, silent_fire_ms;
    /* Opt-in relocation of calls inside GameAssembly (camera lock, silent aim).
     * Off by default; both features fall back to the mouse path. */
    int code_patches;
    unsigned char color[BR_COLOR_COUNT][3];
} INT_CFG;

static INT_CFG g_cfg = {
    1, 1, 1, 1, 1, 1,
    1,
    VK_INSERT, VK_F1,
    60000,
    1, VK_XBUTTON2, 300, 100, RR_AIM_HEAD, 150,
    0,
    0, 35, 50, 0, 350, 1,
    0, 0,
    0, 0, 80, 10, 0,
    1, 120, 1,
    1, 1, 1, 0, 1, 1, 1,
    1, 12, 0x45, 1          /* autoloot, range, key, insta_loot ('E' - VK_E is not a windows.h constant) */
    , 1, 0, 1, 1, 0         /* ign_dead, ign_prone, ign_party, ign_clan, ign_civilian */
    , -1, -1                /* menu position: centred until dragged */
    , 1                     /* camera lock on by default */
    , 1                     /* legit mode on by default */
    , 0, 1, 1, 1, 1         /* show_self, show_clan, show_party, show_police, show_npcs */
    , 1, 1, 1, 1            /* show_cops, show_robbers, show_civilians, show_prisoners */
    , 1, 1, 1, 1, 1         /* head marker, armor, weapon, icons, mk */
    , 1, 0                  /* role labels, crouching */
    , 15000, 15000, 2       /* skeleton range, label range, box thickness */
    , 0, 0, 0, 0, 1         /* chams, vehicle chams, markers, occupants, owner */
    , 1                     /* radar world markers */
    , 0                     /* price source: NPC sale price */
    , { 1, 1, 1, 1, 1, 1, 1 } /* loot tiers */
    , 0                     /* spread visualizer */
    , 1                     /* trigger line of sight */
    , 0, 1, 1, 0            /* ignore police, trigger ignores */
    , 0, 90, 120            /* silent aim, headshot chance %, auto-fire ms */
    , 0                     /* GameAssembly code patches: opt-in, default off */
    , { { 0x56, 0xA8, 0xFF }, { 0xFF, 0xD6, 0x6E }, { 0xFF, 0xBE, 0x5C },
        { 0xC9, 0x9B, 0xFF }, { 0x69, 0xB2, 0xFF }, { 0xFF, 0xFF, 0xFF },
        { 0xFF, 0xFF, 0xFF }, { 0xFF, 0xFF, 0xFF }, { 0xFF, 0xFF, 0xFF },
        { 0xFF, 0xFF, 0xFF }, { 0xFF, 0x56, 0x56 }, { 0x5A, 0xAA, 0xFF },
        { 0x6F, 0xE8, 0x91 }, { 0xDA, 0x99, 0xFF }, { 0xC5, 0xA7, 0xFF } }
};

/* Owned by the render thread: it is the thread that polls the menu keys. */
static int g_menu_open = 0;
static int g_menu_sel = 0;
static int g_menu_tab = 0;   /* TAB_AIM; the tab enum lives with the panel below */
static int g_menu_rebind = 0;
static DWORD g_menu_rebind_at = 0;
static int g_menu_hover = -1;
static int g_menu_hover_tab = -1;
static int g_menu_lmb = 0;
static int g_menu_drag_row = -1;   /* number row being scrubbed by the mouse */
static float g_menu_drag_x0 = 0.0f; /* press point, so a click does not jump */
static int g_menu_drag_moved = 0;
/* Whole-window drag: the title strip is the handle. The grab offset is where
 * inside the window the press landed, so the panel does not jump to the
 * pointer on the first frame. */
static int   g_menu_win_drag = 0;
static int   g_menu_win_moved = 0;
static float g_menu_grab_x = 0.0f, g_menu_grab_y = 0.0f;
/* Panel layout is shared by the painter and the pointer hit test; the window
 * handle and the last painted surface size are what map a cursor position into
 * the swapchain's pixel space. */
static HWND  g_game_hwnd = NULL;
static float g_vw = 0.0f, g_vh = 0.0f;
/* The game clips the pointer while the match runs. The panel releases that
 * clip so the OS cursor can reach its rows, and restores it on close. */
static RECT  g_menu_clip;
static int   g_menu_clip_saved = 0;

static int ini_int(const char* text, const char* key, int fallback) {
    const char* p = text;
    size_t klen = strlen(key);
    while (p && *p) {
        const char* line = p;
        const char* v;
        while (*line == ' ' || *line == '\t' || *line == '\r') ++line;
        /* The key has to be the whole token. A plain prefix compare matches
         * "radar" against "radar_world", "loot" against "loot_tier0" and
         * "trigger" against "trigger_los", which silently reset those three
         * switches on every load because those keys are written earlier. */
        if (_strnicmp(line, key, klen) == 0) {
            v = line + klen;
            while (*v == ' ' || *v == '\t') ++v;
            if (*v == '=') {
                ++v;
                while (*v == ' ' || *v == '\t' || *v == '=') ++v;
                return atoi(v);
            }
        }
        p = strchr(line, '\n');
        if (p) ++p;
    }
    return fallback;
}

static int vk_usable(int vk) { return vk >= 1 && vk <= 254; }

/* The reader layer gates its scanning on the same object the external build
 * shares with the menu, and the aim worker reads the same object. Pushing the
 * internal config here keeps one switch set instead of two that can disagree. */
static void cfg_apply(void) {
    BR_Config* br = br_get();
    int i;
    br->enabled = g_cfg.esp ? 1 : 0;
    br->show_box = g_cfg.boxes ? 1 : 0;
    br->show_name = g_cfg.names ? 1 : 0;
    br->show_distance = g_cfg.distance ? 1 : 0;
    br->show_health = g_cfg.health ? 1 : 0;
    br->show_skeleton = g_cfg.skeleton ? 1 : 0;
    br->show_head = g_cfg.show_head ? 1 : 0;
    br->show_armor = g_cfg.show_armor ? 1 : 0;
    br->show_weapon = g_cfg.show_weapon ? 1 : 0;
    br->esp_weapon_icon = g_cfg.esp_weapon_icon ? 1 : 0;
    br->esp_weapon_mk = g_cfg.esp_weapon_mk ? 1 : 0;
    br->esp_role_label = g_cfg.esp_role_label ? 1 : 0;
    br->show_crouch = g_cfg.show_crouch ? 1 : 0;
    br->show_self = g_cfg.show_self ? 1 : 0;
    br->show_clan = g_cfg.show_clan ? 1 : 0;
    br->show_party = g_cfg.show_party ? 1 : 0;
    br->show_police = g_cfg.show_police ? 1 : 0;
    br->show_npcs = g_cfg.show_npcs ? 1 : 0;
    br->show_cops = g_cfg.show_cops ? 1 : 0;
    br->show_robbers = g_cfg.show_robbers ? 1 : 0;
    br->show_civilians = g_cfg.show_civilians ? 1 : 0;
    br->show_prisoners = g_cfg.show_prisoners ? 1 : 0;
    br->cham_on = g_cfg.cham_on ? 1 : 0;
    br->vehicle_chams = g_cfg.vehicle_chams ? 1 : 0;
    br->show_vehicle_markers = g_cfg.vehicle_markers ? 1 : 0;
    br->show_vehicle_occupants = g_cfg.vehicle_occupants ? 1 : 0;
    br->show_vehicle_owner = g_cfg.vehicle_owner ? 1 : 0;
    br->line_w = g_cfg.line_w;
    br->aim_ignore_dead  = g_cfg.ign_dead  ? 1 : 0;
    br->aim_ignore_prone = g_cfg.ign_prone ? 1 : 0;
    br->aim_ignore_party = g_cfg.ign_party ? 1 : 0;
    br->aim_ignore_clan  = g_cfg.ign_clan  ? 1 : 0;
    br->aim_ignore_civilian = g_cfg.ign_civilian ? 1 : 0;
    /* Relationship target masks. The picker reads dead/prone from the flags
     * above and uses these masks for the relationship bits; the external
     * overlay and the legacy aa_target_* keys read the same fields. */
    br->aim_targets =
        (g_cfg.ign_police ? 0 : RR_REL_POLICE) |
        (g_cfg.ign_clan ? 0 : RR_REL_CLAN) |
        (g_cfg.ign_party ? 0 : RR_REL_PARTY);
    br->trigger_targets =
        (g_cfg.trig_ign_police ? 0 : RR_REL_POLICE) |
        (g_cfg.trig_ign_clan ? 0 : RR_REL_CLAN) |
        (g_cfg.trig_ign_party ? 0 : RR_REL_PARTY);
    br->aa_show_fov = g_cfg.fov_circle ? 1 : 0;
    br->max_distance = g_cfg.max_dist;
    br->esp_text_distance = g_cfg.esp_text_dist;
    br->skel_distance = g_cfg.skel_dist;
    br->aim_enabled = g_cfg.aim ? 1 : 0;
    br->aim_mode = g_cfg.aim_mode;
    br->aim_key = g_cfg.aim_key;
    br->aim_fov = g_cfg.aim_fov;
    br->aim_smooth = g_cfg.aim_smooth;
    br->aim_legit = g_cfg.aim_legit ? 1 : 0;
    br->silent_aim = g_cfg.silent ? 1 : 0;
    br->silent_head = g_cfg.silent_head;
    br->silent_fire_ms = g_cfg.silent_fire_ms;
    br->aa_bone = g_cfg.aim_bone;
    br->aa_dist = g_cfg.aim_dist;
    br->aim_humanize = g_cfg.aim_humanize ? 1 : 0;
    br->aim_humanize_strength = g_cfg.aim_humanize_strength;
    br->aim_humanize_speed = g_cfg.aim_humanize_speed;
    br->aim_bone_random = g_cfg.aim_bone_random ? 1 : 0;
    br->aim_bone_interval = g_cfg.aim_bone_interval;
    br->aa_los_on = g_cfg.aim_los ? 1 : 0;
    br->trigger_los = g_cfg.trigger_los ? 1 : 0;
    br->aim_require_fire = g_cfg.aim_fire ? 1 : 0;
    br->aim_nearest_target = g_cfg.aim_nearest_target ? 1 : 0;
    br->aim_nearest_body = g_cfg.aim_nearest_body ? 1 : 0;
    br->insta_loot = g_cfg.insta_loot ? 1 : 0;
    br->trigger_enabled = g_cfg.trigger ? 1 : 0;
    br->trigger_key = g_cfg.trigger_key;
    br->trigger_delay = g_cfg.trigger_delay;
    br->trigger_fov = g_cfg.trigger_fov;
    br->trigger_head_only = g_cfg.trigger_head ? 1 : 0;
    /* Marker and radar switches. Loot scanning is what fills the caches the
     * radar and the world markers read, so a switch that draws also enables the
     * matching reader flag. Prices ride on the same pass. */
    br->radar_on = g_cfg.radar ? 1 : 0;
    br->radar_range = g_cfg.radar_range;
    br->radar_world = g_cfg.radar_world ? 1 : 0;
    br->show_loot = g_cfg.loot ? 1 : 0;
    br->show_loot_nodes = g_cfg.loot_nodes ? 1 : 0;
    br->show_containers = g_cfg.containers ? 1 : 0;
    br->show_doors = g_cfg.doors ? 1 : 0;
    br->show_dropped_loot = g_cfg.dropped ? 1 : 0;
    br->show_vehicle_loot = g_cfg.vehicle_loot ? 1 : 0;
    br->show_loot_price = g_cfg.prices ? 1 : 0;
    br->loot_price_source = (g_cfg.price_source >= 0 && g_cfg.price_source <= 2)
                                ? g_cfg.price_source : 0;
    br->show_spread_visualizer = g_cfg.show_spread ? 1 : 0;
    br->loot_tier_none = g_cfg.loot_tiers[0] ? 1 : 0;
    br->loot_tier_common = g_cfg.loot_tiers[1] ? 1 : 0;
    br->loot_tier_uncommon = g_cfg.loot_tiers[2] ? 1 : 0;
    br->loot_tier_rare = g_cfg.loot_tiers[3] ? 1 : 0;
    br->loot_tier_epic = g_cfg.loot_tiers[4] ? 1 : 0;
    br->loot_tier_legendary = g_cfg.loot_tiers[5] ? 1 : 0;
    br->loot_tier_exotic = g_cfg.loot_tiers[6] ? 1 : 0;
    br->autoloot = g_cfg.autoloot ? 1 : 0;
    br->autoloot_range = g_cfg.autoloot_range;
    br->autoloot_key = g_cfg.autoloot_key;
    br->menu_key = g_cfg.menu_key;
    br->insert_key = g_cfg.insert_key;
    for (i = 0; i < BR_COLOR_COUNT; ++i)
        memcpy(br->color[i].rgb, g_cfg.color[i], 3);
    /* The aim worker keeps its hands off while the menu is up. */
    br->menu_open = g_menu_open ? 1 : 0;
    rr_aim_set_camera_mode(g_cfg.aim_mode);
    game_allow_code_patches(g_cfg.code_patches);
}

static void cfg_save(void) {
    char path[512];
    FILE* f;
    artifact_path(RR_INT_INI_NAME, path, sizeof path);
    f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "esp=%d\nnames=%d\nboxes=%d\ndistance=%d\nhealth=%d\nskeleton=%d\n",
            g_cfg.esp, g_cfg.names, g_cfg.boxes, g_cfg.distance, g_cfg.health, g_cfg.skeleton);
    fprintf(f, "max_dist=%d\ninsert_key=%d\nmenu_key=%d\n",
            g_cfg.max_dist, g_cfg.insert_key, g_cfg.menu_key);
    fprintf(f, "fov_circle=%d\n", g_cfg.fov_circle);
    fprintf(f, "skel_dist=%d\nesp_text_dist=%d\nline_w=%d\n",
            g_cfg.skel_dist, g_cfg.esp_text_dist, g_cfg.line_w);
    fprintf(f, "show_self=%d\nshow_clan=%d\nshow_party=%d\nshow_police=%d\nshow_npcs=%d\n"
               "show_cops=%d\nshow_robbers=%d\nshow_civilians=%d\nshow_prisoners=%d\n",
            g_cfg.show_self, g_cfg.show_clan, g_cfg.show_party, g_cfg.show_police,
            g_cfg.show_npcs, g_cfg.show_cops, g_cfg.show_robbers,
            g_cfg.show_civilians, g_cfg.show_prisoners);
    fprintf(f, "show_head=%d\nshow_armor=%d\nshow_weapon=%d\nesp_weapon_icon=%d\n"
               "esp_weapon_mk=%d\nesp_role_label=%d\nshow_crouch=%d\n",
            g_cfg.show_head, g_cfg.show_armor, g_cfg.show_weapon,
            g_cfg.esp_weapon_icon, g_cfg.esp_weapon_mk, g_cfg.esp_role_label,
            g_cfg.show_crouch);
    fprintf(f, "cham_on=%d\nvehicle_chams=%d\nvehicle_markers=%d\n"
               "vehicle_occupants=%d\nvehicle_owner=%d\n",
            g_cfg.cham_on, g_cfg.vehicle_chams, g_cfg.vehicle_markers,
            g_cfg.vehicle_occupants, g_cfg.vehicle_owner);
    fprintf(f, "radar_world=%d\nprice_source=%d\nshow_spread=%d\ntrigger_los=%d\n",
            g_cfg.radar_world, g_cfg.price_source, g_cfg.show_spread,
            g_cfg.trigger_los);
    fprintf(f, "ign_dead=%d\nign_prone=%d\nign_party=%d\nign_clan=%d\n"
               "ign_civilian=%d\nign_police=%d\n"
               "trig_ign_clan=%d\ntrig_ign_party=%d\ntrig_ign_police=%d\n",
            g_cfg.ign_dead, g_cfg.ign_prone, g_cfg.ign_party, g_cfg.ign_clan,
            g_cfg.ign_civilian, g_cfg.ign_police,
            g_cfg.trig_ign_clan, g_cfg.trig_ign_party, g_cfg.trig_ign_police);
    {
        int tier;
        for (tier = 0; tier < 7; ++tier)
            fprintf(f, "loot_tier%d=%d\n", tier, g_cfg.loot_tiers[tier]);
        for (tier = 0; tier < BR_COLOR_COUNT; ++tier)
            fprintf(f, "color%d=%d\n", tier,
                    (g_cfg.color[tier][0] << 16) |
                    (g_cfg.color[tier][1] << 8) |
                    g_cfg.color[tier][2]);
    }
    fprintf(f, "aim=%d\naim_key=%d\naim_fov=%d\naim_smooth=%d\naim_bone=%d\naim_dist=%d\n",
            g_cfg.aim, g_cfg.aim_key, g_cfg.aim_fov, g_cfg.aim_smooth,
            g_cfg.aim_bone, g_cfg.aim_dist);
    fprintf(f, "aim_fire=%d\naim_mode=%d\naim_legit=%d\n",
            g_cfg.aim_fire, g_cfg.aim_mode, g_cfg.aim_legit);
    fprintf(f, "silent=%d\nsilent_head=%d\nsilent_fire_ms=%d\ncode_patches=%d\n",
            g_cfg.silent, g_cfg.silent_head, g_cfg.silent_fire_ms, g_cfg.code_patches);
    fprintf(f, "aim_humanize=%d\naim_humanize_strength=%d\naim_humanize_speed=%d\n"
               "aim_bone_random=%d\naim_bone_interval=%d\naim_los=%d\n"
               "aim_nearest_target=%d\naim_nearest_body=%d\n",
            g_cfg.aim_humanize, g_cfg.aim_humanize_strength, g_cfg.aim_humanize_speed,
            g_cfg.aim_bone_random, g_cfg.aim_bone_interval, g_cfg.aim_los,
            g_cfg.aim_nearest_target, g_cfg.aim_nearest_body);
    fprintf(f, "trigger=%d\ntrigger_key=%d\ntrigger_delay=%d\ntrigger_fov=%d\ntrigger_head=%d\n",
            g_cfg.trigger, g_cfg.trigger_key, g_cfg.trigger_delay, g_cfg.trigger_fov,
            g_cfg.trigger_head);
    fprintf(f, "radar=%d\nradar_range=%d\nradar_loot=%d\n",
            g_cfg.radar, g_cfg.radar_range, g_cfg.radar_world);
    fprintf(f, "loot=%d\nloot_nodes=%d\ncontainers=%d\ndoors=%d\ndropped=%d\n"
               "vehicle_loot=%d\nprices=%d\n",
            g_cfg.loot, g_cfg.loot_nodes, g_cfg.containers, g_cfg.doors,
            g_cfg.dropped, g_cfg.vehicle_loot, g_cfg.prices);
    fprintf(f, "autoloot=%d\nautoloot_range=%d\nautoloot_key=%d\ninsta_loot=%d\n",
            g_cfg.autoloot, g_cfg.autoloot_range, g_cfg.autoloot_key,
            g_cfg.insta_loot);
    fprintf(f, "menu_x=%d\nmenu_y=%d\n", g_cfg.menu_x, g_cfg.menu_y);
    fclose(f);
}

static void cfg_load(void) {
    char path[512];
    FILE* f;
    char buf[4096];
    size_t n;
    artifact_path(RR_INT_INI_NAME, path, sizeof path);
    f = fopen(path, "rb");
    if (!f) return;
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    g_cfg.esp      = ini_int(buf, "esp", g_cfg.esp);
    g_cfg.names    = ini_int(buf, "names", g_cfg.names);
    g_cfg.boxes    = ini_int(buf, "boxes", g_cfg.boxes);
    g_cfg.distance = ini_int(buf, "distance", g_cfg.distance);
    g_cfg.health   = ini_int(buf, "health", g_cfg.health);
    g_cfg.skeleton = ini_int(buf, "skeleton", g_cfg.skeleton);
    g_cfg.max_dist = ini_int(buf, "max_dist", g_cfg.max_dist);
    g_cfg.insert_key = ini_int(buf, "insert_key", g_cfg.insert_key);
    g_cfg.menu_key = ini_int(buf, "menu_key", g_cfg.menu_key);
    g_cfg.fov_circle = ini_int(buf, "fov_circle", g_cfg.fov_circle);
    g_cfg.skel_dist = ini_int(buf, "skel_dist", g_cfg.skel_dist);
    g_cfg.esp_text_dist = ini_int(buf, "esp_text_dist", g_cfg.esp_text_dist);
    g_cfg.line_w = ini_int(buf, "line_w", g_cfg.line_w);
    g_cfg.show_self = ini_int(buf, "show_self", g_cfg.show_self);
    g_cfg.show_clan = ini_int(buf, "show_clan", g_cfg.show_clan);
    g_cfg.show_party = ini_int(buf, "show_party", g_cfg.show_party);
    g_cfg.show_police = ini_int(buf, "show_police", g_cfg.show_police);
    g_cfg.show_npcs = ini_int(buf, "show_npcs", g_cfg.show_npcs);
    g_cfg.show_cops = ini_int(buf, "show_cops", g_cfg.show_cops);
    g_cfg.show_robbers = ini_int(buf, "show_robbers", g_cfg.show_robbers);
    g_cfg.show_civilians = ini_int(buf, "show_civilians", g_cfg.show_civilians);
    g_cfg.show_prisoners = ini_int(buf, "show_prisoners", g_cfg.show_prisoners);
    g_cfg.show_head = ini_int(buf, "show_head", g_cfg.show_head);
    g_cfg.show_armor = ini_int(buf, "show_armor", g_cfg.show_armor);
    g_cfg.show_weapon = ini_int(buf, "show_weapon", g_cfg.show_weapon);
    g_cfg.esp_weapon_icon = ini_int(buf, "esp_weapon_icon", g_cfg.esp_weapon_icon);
    g_cfg.esp_weapon_mk = ini_int(buf, "esp_weapon_mk", g_cfg.esp_weapon_mk);
    g_cfg.esp_role_label = ini_int(buf, "esp_role_label", g_cfg.esp_role_label);
    g_cfg.show_crouch = ini_int(buf, "show_crouch", g_cfg.show_crouch);
    g_cfg.cham_on = ini_int(buf, "cham_on", g_cfg.cham_on);
    g_cfg.vehicle_chams = ini_int(buf, "vehicle_chams", g_cfg.vehicle_chams);
    g_cfg.vehicle_markers = ini_int(buf, "vehicle_markers", g_cfg.vehicle_markers);
    g_cfg.vehicle_occupants = ini_int(buf, "vehicle_occupants", g_cfg.vehicle_occupants);
    g_cfg.vehicle_owner = ini_int(buf, "vehicle_owner", g_cfg.vehicle_owner);
    g_cfg.radar_world = ini_int(buf, "radar_world",
                                ini_int(buf, "radar_loot", g_cfg.radar_world));
    g_cfg.price_source = ini_int(buf, "price_source", g_cfg.price_source);
    g_cfg.show_spread = ini_int(buf, "show_spread", g_cfg.show_spread);
    g_cfg.trigger_los = ini_int(buf, "trigger_los", g_cfg.trigger_los);
    g_cfg.ign_dead = ini_int(buf, "ign_dead", g_cfg.ign_dead);
    g_cfg.ign_prone = ini_int(buf, "ign_prone", g_cfg.ign_prone);
    g_cfg.ign_party = ini_int(buf, "ign_party", g_cfg.ign_party);
    g_cfg.ign_clan = ini_int(buf, "ign_clan", g_cfg.ign_clan);
    g_cfg.ign_civilian = ini_int(buf, "ign_civilian", g_cfg.ign_civilian);
    g_cfg.ign_police = ini_int(buf, "ign_police", g_cfg.ign_police);
    g_cfg.trig_ign_clan = ini_int(buf, "trig_ign_clan", g_cfg.trig_ign_clan);
    g_cfg.trig_ign_party = ini_int(buf, "trig_ign_party", g_cfg.trig_ign_party);
    g_cfg.trig_ign_police = ini_int(buf, "trig_ign_police", g_cfg.trig_ign_police);
    {
        int tier;
        for (tier = 0; tier < 7; ++tier) {
            char key[24];
            _snprintf_s(key, sizeof key, _TRUNCATE, "loot_tier%d", tier);
            g_cfg.loot_tiers[tier] = ini_int(buf, key, g_cfg.loot_tiers[tier]);
        }
        for (tier = 0; tier < BR_COLOR_COUNT; ++tier) {
            char key[24];
            const int fallback = (g_cfg.color[tier][0] << 16) |
                                 (g_cfg.color[tier][1] << 8) |
                                 g_cfg.color[tier][2];
            int packed;
            _snprintf_s(key, sizeof key, _TRUNCATE, "color%d", tier);
            packed = ini_int(buf, key, fallback);
            g_cfg.color[tier][0] = (unsigned char)((packed >> 16) & 0xFF);
            g_cfg.color[tier][1] = (unsigned char)((packed >> 8) & 0xFF);
            g_cfg.color[tier][2] = (unsigned char)(packed & 0xFF);
        }
    }
    g_cfg.aim      = ini_int(buf, "aim", g_cfg.aim);
    g_cfg.aim_key  = ini_int(buf, "aim_key", g_cfg.aim_key);
    g_cfg.aim_fov  = ini_int(buf, "aim_fov", g_cfg.aim_fov);
    g_cfg.aim_smooth = ini_int(buf, "aim_smooth", g_cfg.aim_smooth);
    g_cfg.aim_bone = ini_int(buf, "aim_bone", g_cfg.aim_bone);
    g_cfg.aim_dist = ini_int(buf, "aim_dist", g_cfg.aim_dist);
    g_cfg.aim_fire = ini_int(buf, "aim_fire", g_cfg.aim_fire);
    g_cfg.aim_mode = ini_int(buf, "aim_mode", g_cfg.aim_mode);
    g_cfg.aim_legit = ini_int(buf, "aim_legit", g_cfg.aim_legit);
    g_cfg.silent = ini_int(buf, "silent", g_cfg.silent);
    g_cfg.silent_head = ini_int(buf, "silent_head", g_cfg.silent_head);
    g_cfg.silent_fire_ms = ini_int(buf, "silent_fire_ms", g_cfg.silent_fire_ms);
    g_cfg.code_patches = ini_int(buf, "code_patches", g_cfg.code_patches);
    g_cfg.aim_humanize = ini_int(buf, "aim_humanize", g_cfg.aim_humanize);
    g_cfg.aim_humanize_strength = ini_int(buf, "aim_humanize_strength",
                                          g_cfg.aim_humanize_strength);
    g_cfg.aim_humanize_speed = ini_int(buf, "aim_humanize_speed",
                                       g_cfg.aim_humanize_speed);
    g_cfg.aim_bone_random = ini_int(buf, "aim_bone_random", g_cfg.aim_bone_random);
    g_cfg.aim_bone_interval = ini_int(buf, "aim_bone_interval",
                                      g_cfg.aim_bone_interval);
    g_cfg.aim_los = ini_int(buf, "aim_los", g_cfg.aim_los);
    g_cfg.aim_nearest_target = ini_int(buf, "aim_nearest_target", g_cfg.aim_nearest_target);
    g_cfg.aim_nearest_body = ini_int(buf, "aim_nearest_body", g_cfg.aim_nearest_body);
    g_cfg.trigger  = ini_int(buf, "trigger", g_cfg.trigger);
    g_cfg.trigger_key = ini_int(buf, "trigger_key", g_cfg.trigger_key);
    g_cfg.trigger_delay = ini_int(buf, "trigger_delay", g_cfg.trigger_delay);
    g_cfg.trigger_fov = ini_int(buf, "trigger_fov", g_cfg.trigger_fov);
    g_cfg.trigger_head = ini_int(buf, "trigger_head", g_cfg.trigger_head);
    g_cfg.radar    = ini_int(buf, "radar", g_cfg.radar);
    g_cfg.radar_range = ini_int(buf, "radar_range", g_cfg.radar_range);
    g_cfg.radar_loot  = ini_int(buf, "radar_loot", g_cfg.radar_loot);
    g_cfg.loot     = ini_int(buf, "loot", g_cfg.loot);
    g_cfg.loot_nodes = ini_int(buf, "loot_nodes", g_cfg.loot_nodes);
    g_cfg.containers = ini_int(buf, "containers", g_cfg.containers);
    g_cfg.doors    = ini_int(buf, "doors", g_cfg.doors);
    g_cfg.dropped  = ini_int(buf, "dropped", g_cfg.dropped);
    g_cfg.vehicle_loot = ini_int(buf, "vehicle_loot", g_cfg.vehicle_loot);
    g_cfg.prices   = ini_int(buf, "prices", g_cfg.prices);
    g_cfg.autoloot = ini_int(buf, "autoloot", g_cfg.autoloot);
    g_cfg.autoloot_range = ini_int(buf, "autoloot_range", g_cfg.autoloot_range);
    g_cfg.autoloot_key = ini_int(buf, "autoloot_key", g_cfg.autoloot_key);
    g_cfg.insta_loot = ini_int(buf, "insta_loot", g_cfg.insta_loot);
    g_cfg.menu_x   = ini_int(buf, "menu_x", g_cfg.menu_x);
    g_cfg.menu_y   = ini_int(buf, "menu_y", g_cfg.menu_y);

    if (g_cfg.max_dist < 1000) g_cfg.max_dist = 1000;
    if (g_cfg.max_dist > 200000) g_cfg.max_dist = 200000;
    if (g_cfg.skel_dist < 0) g_cfg.skel_dist = 0;
    if (g_cfg.skel_dist > 200000) g_cfg.skel_dist = 200000;
    if (g_cfg.esp_text_dist < 0) g_cfg.esp_text_dist = 0;
    if (g_cfg.esp_text_dist > 200000) g_cfg.esp_text_dist = 200000;
    if (g_cfg.line_w < 1) g_cfg.line_w = 1;
    if (g_cfg.line_w > 4) g_cfg.line_w = 4;
    if (g_cfg.price_source < 0 || g_cfg.price_source > 2) g_cfg.price_source = 0;
    if (!vk_usable(g_cfg.insert_key)) g_cfg.insert_key = VK_INSERT;
    if (!vk_usable(g_cfg.menu_key)) g_cfg.menu_key = VK_F1;
    if (!vk_usable(g_cfg.aim_key)) g_cfg.aim_key = VK_XBUTTON2;
    if (g_cfg.aim_fov < 10) g_cfg.aim_fov = 10;
    if (g_cfg.aim_fov > 300) g_cfg.aim_fov = 300;
    if (g_cfg.aim_smooth < 1) g_cfg.aim_smooth = 1;
    if (g_cfg.aim_smooth > 100) g_cfg.aim_smooth = 100;
    if (g_cfg.aim_bone < 0 || g_cfg.aim_bone >= RR_AIM_GROUP_COUNT) g_cfg.aim_bone = RR_AIM_CHEST;
    if (g_cfg.aim_dist < 0) g_cfg.aim_dist = 0;
    if (g_cfg.aim_dist > 1000) g_cfg.aim_dist = 1000;
    if (g_cfg.aim_mode < 0 || g_cfg.aim_mode > 1) g_cfg.aim_mode = 1;
    if (g_cfg.aim_legit < 0 || g_cfg.aim_legit > 1) g_cfg.aim_legit = 1;
    if (g_cfg.silent < 0 || g_cfg.silent > 1) g_cfg.silent = 0;
    if (g_cfg.silent_head < 0) g_cfg.silent_head = 0;
    if (g_cfg.silent_head > 100) g_cfg.silent_head = 100;
    if (g_cfg.silent_fire_ms < 0) g_cfg.silent_fire_ms = 0;
    if (g_cfg.silent_fire_ms > 1000) g_cfg.silent_fire_ms = 1000;
    if (g_cfg.code_patches < 0 || g_cfg.code_patches > 1) g_cfg.code_patches = 0;
    if (g_cfg.aim_humanize < 0 || g_cfg.aim_humanize > 1) g_cfg.aim_humanize = 0;
    if (g_cfg.aim_humanize_strength < 0) g_cfg.aim_humanize_strength = 0;
    if (g_cfg.aim_humanize_strength > 100) g_cfg.aim_humanize_strength = 100;
    if (g_cfg.aim_humanize_speed < 1) g_cfg.aim_humanize_speed = 1;
    if (g_cfg.aim_humanize_speed > 100) g_cfg.aim_humanize_speed = 100;
    if (g_cfg.aim_bone_random < 0 || g_cfg.aim_bone_random > 1) g_cfg.aim_bone_random = 0;
    if (g_cfg.aim_bone_interval < 50) g_cfg.aim_bone_interval = 50;
    if (g_cfg.aim_bone_interval > 2000) g_cfg.aim_bone_interval = 2000;
    if (g_cfg.aim_los < 0 || g_cfg.aim_los > 1) g_cfg.aim_los = 1;
    if (g_cfg.aim_nearest_target < 0 || g_cfg.aim_nearest_target > 1)
        g_cfg.aim_nearest_target = 0;
    if (g_cfg.aim_nearest_body < 0 || g_cfg.aim_nearest_body > 1)
        g_cfg.aim_nearest_body = 0;
    if (g_cfg.trigger_fov < 1) g_cfg.trigger_fov = 1;
    if (g_cfg.trigger_fov > 80) g_cfg.trigger_fov = 80;
    if (g_cfg.trigger_key < 0) g_cfg.trigger_key = 0;
    if (g_cfg.trigger_delay < 0) g_cfg.trigger_delay = 0;
    if (g_cfg.radar_range < 25) g_cfg.radar_range = 25;
    if (g_cfg.radar_range > 500) g_cfg.radar_range = 500;
    if (g_cfg.autoloot_range < 2) g_cfg.autoloot_range = 2;
    if (g_cfg.autoloot_range > 50) g_cfg.autoloot_range = 50;
    if (g_cfg.autoloot_key < 0 || g_cfg.autoloot_key > 254) g_cfg.autoloot_key = 0;
    if (g_cfg.insta_loot < 0 || g_cfg.insta_loot > 1) g_cfg.insta_loot = 0;
    if (g_cfg.trigger_los < 0 || g_cfg.trigger_los > 1) g_cfg.trigger_los = 1;
    {
        int tier;
        for (tier = 0; tier < 7; ++tier)
            if (g_cfg.loot_tiers[tier] < 0 || g_cfg.loot_tiers[tier] > 1)
                g_cfg.loot_tiers[tier] = 1;
    }
    if (g_cfg.ign_dead < 0 || g_cfg.ign_dead > 1) g_cfg.ign_dead = 1;
    if (g_cfg.ign_prone < 0 || g_cfg.ign_prone > 1) g_cfg.ign_prone = 0;
    if (g_cfg.ign_party < 0 || g_cfg.ign_party > 1) g_cfg.ign_party = 1;
    if (g_cfg.ign_clan < 0 || g_cfg.ign_clan > 1) g_cfg.ign_clan = 1;
    if (g_cfg.ign_civilian < 0 || g_cfg.ign_civilian > 1) g_cfg.ign_civilian = 0;
    if (g_cfg.ign_police < 0 || g_cfg.ign_police > 1) g_cfg.ign_police = 0;
    if (g_cfg.trig_ign_clan < 0 || g_cfg.trig_ign_clan > 1) g_cfg.trig_ign_clan = 1;
    if (g_cfg.trig_ign_party < 0 || g_cfg.trig_ign_party > 1) g_cfg.trig_ign_party = 1;
    if (g_cfg.trig_ign_police < 0 || g_cfg.trig_ign_police > 1) g_cfg.trig_ign_police = 0;
    if (g_cfg.menu_x < 0 || g_cfg.menu_y < 0) {
        g_cfg.menu_x = -1;
        g_cfg.menu_y = -1;
    }
    cfg_apply();
}

/* ---- Direct2D / DirectWrite overlay ------------------------------------- */

static IDXGISwapChain*       g_swap = NULL;
static ID3D11Device*         g_dev = NULL;
static ID2D1Factory1*        g_d2d_factory = NULL;
static ID2D1Device*          g_d2d_dev = NULL;
static ID2D1DeviceContext*   g_d2d_ctx = NULL;
static ID2D1Bitmap1*         g_target = NULL;
static ID2D1SolidColorBrush* g_brush = NULL;
static IDWriteFactory*       g_dw = NULL;
static IDWriteTextFormat*    g_fmt = NULL;
static IDWriteTextFormat*    g_fmt_l = NULL;
static IDWriteTextFormat*    g_fmt_r = NULL;
static IDWriteTextFormat*    g_fmt_t = NULL;
/* Unified menu faces. The GameSense-remake skin uses Tahoma/Verdana shapes:
 * a compact grotesque for labels, bold values that stay monospaced so digits
 * do not dance while dragging, and a small centred face for the tab rail. */
static IDWriteTextFormat*    g_fmt_ui = NULL;
static IDWriteTextFormat*    g_fmt_uiv = NULL;
static IDWriteTextFormat*    g_fmt_big = NULL;
static IDWriteTextFormat*    g_fmt_small = NULL;
static IDWriteTextFormat*    g_fmt_small_r = NULL;
static IDWriteTextFormat*    g_fmt_key = NULL;
static IDWriteTextFormat*    g_fmt_tab = NULL;
static IDWriteTextFormat*    g_fmt_tiny = NULL;
/* Native menu faces. Sizes are CSS pixels from menu.html; the panel transform
 * scales them together with the geometry. */
static IDWriteTextFormat*    g_fmt_h2 = NULL;
static IDWriteTextFormat*    g_fmt_note = NULL;
static IDWriteTextFormat*    g_fmt_brand = NULL;
static IDWriteTextFormat*    g_fmt_pill = NULL;
static IDWriteTextFormat*    g_fmt_btn = NULL;
static IDWriteTextFormat*    g_fmt_combo = NULL;
static IDWriteTextFormat*    g_fmt_bind = NULL;
static IDWriteTextFormat*    g_fmt_hex = NULL;
static volatile LONG         g_draw_on = 1;
static volatile LONG         g_frames = 0;
static volatile LONG         g_players_seen = 0;

/* Frame-cost telemetry, accumulated over one heartbeat window. QPC is used
 * because the 15.6 ms GetTickCount granularity cannot see a 2 ms snapshot or a
 * text-layout stall. */
static LONGLONG g_qpc_freq = 0;
static unsigned long long g_prof_snap_ticks = 0, g_prof_draw_ticks = 0, g_prof_los_ticks = 0;
static unsigned g_prof_frames = 0, g_prof_snaps = 0, g_prof_los_calls = 0;
static unsigned g_prof_text_builds = 0, g_prof_loot_labels = 0;

static unsigned long long prof_ticks(void) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (unsigned long long)t.QuadPart;
}

typedef HRESULT(STDMETHODCALLTYPE* PresentFn)(IDXGISwapChain*, UINT, UINT);
typedef HRESULT(STDMETHODCALLTYPE* Present1Fn)(IDXGISwapChain*, UINT, UINT,
                                               const DXGI_PRESENT_PARAMETERS*);
typedef HRESULT(STDMETHODCALLTYPE* ResizeFn)(IDXGISwapChain*, UINT, UINT, UINT, DXGI_FORMAT, UINT);
static PresentFn  g_present_orig = NULL;
static Present1Fn g_present1_orig = NULL;
static ResizeFn   g_resize_orig = NULL;
/* Trampolines that live inside dxgi's own executable range. Both the vtable and
 * any cached method pointer are redirected to these instead of to this image:
 * a pointer into dxgi is indistinguishable from a legitimate one at the only
 * check that is cheap to make - which module a target address belongs to. */
static void*      g_present_stub = NULL;
static void*      g_present1_stub = NULL;
static void*      g_resize_stub = NULL;
static void**    g_vt = NULL;
static int       g_fmt_logged = 0;
static int       g_fail_logged = 0;

static D2D1_COLOR_F col(UINT32 argb, float mul) {
    D2D1_COLOR_F c;
    float a = ((argb >> 24) & 0xFF) / 255.0f * mul;
    c.a = a;
    c.r = ((argb >> 16) & 0xFF) / 255.0f * a;
    c.g = ((argb >> 8) & 0xFF) / 255.0f * a;
    c.b = (argb & 0xFF) / 255.0f * a;
    return c;
}

/* One face helper for the menu. Everything is vertically centred so a row can
 * pass its full height as the layout rect; alignment is the only difference
 * between the label, value and hint faces. */
static IDWriteTextFormat* make_ui_fmt(const wchar_t* family,
                                      DWRITE_FONT_WEIGHT weight, float size,
                                      DWRITE_TEXT_ALIGNMENT align) {
    IDWriteTextFormat* f = NULL;
    if (!g_dw) return NULL;
    HRESULT hr = g_dw->CreateTextFormat(family, NULL, weight,
                                        DWRITE_FONT_STYLE_NORMAL,
                                        DWRITE_FONT_STRETCH_NORMAL, size,
                                        L"en-us", &f);
    if ((FAILED(hr) || !f) && wcscmp(family, L"Segoe UI") != 0) {
        g_dw->CreateTextFormat(L"Segoe UI", NULL, weight,
                               DWRITE_FONT_STYLE_NORMAL,
                               DWRITE_FONT_STRETCH_NORMAL, size,
                               L"en-us", &f);
    }
    if (f) {
        f->SetTextAlignment(align);
        f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
        f->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    }
    return f;
}

static void drop_target(void) {
    if (g_d2d_ctx) g_d2d_ctx->SetTarget(NULL);
    if (g_target) { g_target->Release(); g_target = NULL; }
}

static int make_target(void) {
    IDXGISurface* surf = NULL;
    DXGI_SWAP_CHAIN_DESC desc;
    D2D1_BITMAP_PROPERTIES1 bp;
    DXGI_FORMAT fmt = DXGI_FORMAT_B8G8R8A8_UNORM;
    HRESULT hr;
    int attempt;

    if (!g_swap || !g_d2d_ctx) return 0;
    drop_target();

    /* The buffer format belongs to the swapchain, not to us: Unity presents
     * R8G8B8A8 on some paths and B8G8R8A8 on others, and D2D rejects a bitmap
     * whose description does not match the surface. */
    memset(&desc, 0, sizeof desc);
    if (SUCCEEDED(g_swap->GetDesc(&desc)) && desc.BufferDesc.Format != DXGI_FORMAT_UNKNOWN) {
        fmt = desc.BufferDesc.Format;
        if (!g_fmt_logged) {
            g_fmt_logged = 1;
            ilog("target: swapchain %ux%u fmt=%d count=%u effect=%u",
                 desc.BufferDesc.Width, desc.BufferDesc.Height, (int)fmt,
                 desc.BufferCount, (unsigned)desc.SwapEffect);
        }
    }

    hr = g_swap->GetBuffer(0, __uuidof(IDXGISurface), (void**)&surf);
    if (FAILED(hr) || !surf) {
        if (!g_fail_logged) { g_fail_logged = 1; ilog("target: GetBuffer failed hr=0x%08lX", (unsigned)hr); }
        return 0;
    }

    /* Premultiplied first, then ignore-alpha: one of the two matches the
     * surface's own alpha mode on every swapchain we have seen. */
    for (attempt = 0; attempt < 2 && !g_target; ++attempt) {
        memset(&bp, 0, sizeof bp);
        bp.pixelFormat.format = fmt;
        bp.pixelFormat.alphaMode = attempt == 0 ? D2D1_ALPHA_MODE_PREMULTIPLIED
                                               : D2D1_ALPHA_MODE_IGNORE;
        bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW;
        bp.dpiX = bp.dpiY = 96.0f;
        hr = g_d2d_ctx->CreateBitmapFromDxgiSurface(surf, &bp, &g_target);
        if (FAILED(hr)) g_target = NULL;
    }
    surf->Release();

    if (!g_target) {
        if (!g_fail_logged) {
            g_fail_logged = 1;
            ilog("target: CreateBitmapFromDxgiSurface failed hr=0x%08lX (fmt=%d)", (unsigned)hr, (int)fmt);
        }
        return 0;
    }
    g_fail_logged = 0;
    g_d2d_ctx->SetTarget(g_target);
    return 1;
}

static int d2d_init(IDXGISwapChain* swap) {
    ID3D11Device* dev = NULL;
    IDXGIDevice* dxgi_dev = NULL;
    HRESULT hr;

    if (g_d2d_ctx) return 1;
    hr = swap->GetDevice(__uuidof(ID3D11Device), (void**)&dev);
    if (FAILED(hr) || !dev) { ilog("d2d: swapchain GetDevice failed hr=0x%08lX", (unsigned)hr); return 0; }
    g_dev = dev;
    if (FAILED(dev->QueryInterface(__uuidof(IDXGIDevice), (void**)&dxgi_dev)) || !dxgi_dev) {
        ilog("d2d: no IDXGIDevice on the game's swapchain");
        return 0;
    }
    if (!g_d2d_factory) {
        D2D1_FACTORY_OPTIONS o;
        memset(&o, 0, sizeof o);
        if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,
                                     __uuidof(ID2D1Factory1), &o, (void**)&g_d2d_factory))) {
            dxgi_dev->Release();
            return 0;
        }
    }
    hr = g_d2d_factory->CreateDevice(dxgi_dev, &g_d2d_dev);
    if (FAILED(hr) || !g_d2d_dev) {
        ilog("d2d: CreateDevice failed hr=0x%08lX", (unsigned)hr);
        dxgi_dev->Release();
        return 0;
    }
    dxgi_dev->Release();
    hr = g_d2d_dev->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &g_d2d_ctx);
    if (FAILED(hr)) { ilog("d2d: CreateDeviceContext failed hr=0x%08lX", (unsigned)hr); return 0; }
    if (SUCCEEDED(g_d2d_ctx->CreateSolidColorBrush(col(0xFFFFFFFF, 1.0f), &g_brush))) {
        /* brush is recoloured per primitive; creation only reserves it */
    }

    if (!g_dw)
        DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                            (IUnknown**)&g_dw);
    if (g_dw && !g_fmt) {
        g_dw->CreateTextFormat(L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                               DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                               12.0f, L"en-us", &g_fmt);
    }
    if (g_fmt) {
        g_fmt->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        g_fmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    }
    /* Menu faces: rows are left-aligned labels with right-aligned values, and
     * the panel header is one weight heavier than the world labels. */
    if (g_dw) {
        if (!g_fmt_l)
            g_dw->CreateTextFormat(L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                                   DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                   16.0f, L"en-us", &g_fmt_l);
        if (!g_fmt_r)
            g_dw->CreateTextFormat(L"Consolas", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                   DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                   16.0f, L"en-us", &g_fmt_r);
        if (!g_fmt_t)
            g_dw->CreateTextFormat(L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_BOLD,
                                   DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                   19.0f, L"en-us", &g_fmt_t);
        if (g_fmt_l) {
            g_fmt_l->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
            g_fmt_l->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        }
        if (g_fmt_r) {
            g_fmt_r->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_TRAILING);
            g_fmt_r->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        }
        if (g_fmt_t) g_fmt_t->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);

        /* Native menu faces, sized from menu.html: 11.5px body, 10.5px panel
         * headings, 9.5px notes, 8px rail labels. */
        if (!g_fmt_ui)
            g_fmt_ui = make_ui_fmt(L"Verdana", DWRITE_FONT_WEIGHT_NORMAL,
                                   11.5f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_uiv)
            g_fmt_uiv = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_BOLD,
                                    9.5f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_big)
            g_fmt_big = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_BOLD,
                                    11.0f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_small)
            g_fmt_small = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                      10.0f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_small_r)
            g_fmt_small_r = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                        10.0f, DWRITE_TEXT_ALIGNMENT_TRAILING);
        if (!g_fmt_key)
            g_fmt_key = make_ui_fmt(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL,
                                    9.0f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_tab)
            g_fmt_tab = make_ui_fmt(L"Verdana", DWRITE_FONT_WEIGHT_NORMAL,
                                    8.0f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_tiny)
            g_fmt_tiny = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                     9.0f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_h2)
            g_fmt_h2 = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_BOLD,
                                   10.5f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_note) {
            g_fmt_note = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                     9.5f, DWRITE_TEXT_ALIGNMENT_LEADING);
            if (g_fmt_note)
                g_fmt_note->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
        }
        if (!g_fmt_brand)
            g_fmt_brand = make_ui_fmt(L"Verdana", DWRITE_FONT_WEIGHT_BOLD,
                                      9.5f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_pill)
            g_fmt_pill = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                     9.5f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_btn)
            g_fmt_btn = make_ui_fmt(L"Tahoma", DWRITE_FONT_WEIGHT_NORMAL,
                                    10.0f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_combo)
            g_fmt_combo = make_ui_fmt(L"Verdana", DWRITE_FONT_WEIGHT_NORMAL,
                                      11.0f, DWRITE_TEXT_ALIGNMENT_LEADING);
        if (!g_fmt_bind)
            g_fmt_bind = make_ui_fmt(L"Verdana", DWRITE_FONT_WEIGHT_NORMAL,
                                     11.0f, DWRITE_TEXT_ALIGNMENT_CENTER);
        if (!g_fmt_hex)
            g_fmt_hex = make_ui_fmt(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL,
                                    9.0f, DWRITE_TEXT_ALIGNMENT_LEADING);
    }
    ilog("d2d: context ready, device=%p", (void*)g_dev);
    return 1;
}

/* ---- shared drawing and key helpers ------------------------------------- */

/* Edge and repeat state for a polled virtual key. The panel polls keys instead
 * of taking window messages: the game's input gate owns the message stream, so
 * this is the only path that works whether or not the game has focus. */
typedef struct { int held; DWORD next; } KEYREP;

static int key_down(int vk) {
    return vk > 0 && vk < 256 && (GetAsyncKeyState(vk) & 0x8000) != 0;
}

/* One event per physical press; no repeat. Menu and Escape use this. */
static int key_edge(int vk, KEYREP* k) {
    const int down = key_down(vk);
    const int edge = down && !k->held;
    k->held = down;
    return edge;
}

/* First press immediately, then 400 ms before the first repeat and 45 ms
 * between the rest. Arrow and page keys use this to scroll. */
static int key_rep(int vk, KEYREP* k) {
    const DWORD now = GetTickCount();
    const int down = key_down(vk);
    int hit = 0;
    if (!down) {
        k->held = 0;
        k->next = 0;
        return 0;
    }
    if (!k->held) {
        k->held = 1;
        hit = 1;
        k->next = now + 400u;
    } else if ((long)(now - k->next) >= 0) {
        hit = 1;
        k->next = now + 45u;
    }
    return hit;
}

/* Game strings are UTF-8; fall back to the ANSI page for the occasional
 * legacy name so a bad byte sequence does not blank the caption. */
static void narrow_to_wide(const char* s, wchar_t* out, int cap) {
    int n;
    if (!out || cap < 1) return;
    out[0] = 0;
    if (!s || !*s) return;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, cap);
    if (n <= 0)
        MultiByteToWideChar(CP_ACP, 0, s, -1, out, cap);
    out[cap - 1] = 0;
}

static void text_in(const wchar_t* s, D2D1_RECT_F r, UINT32 argb,
                    IDWriteTextFormat* f) {
    if (!s || !*s || !f || !g_d2d_ctx || !g_brush) return;
    g_brush->SetColor(col(argb, 1.0f));
    g_d2d_ctx->DrawText(s, (UINT32)wcslen(s), f, r, g_brush,
                        D2D1_DRAW_TEXT_OPTIONS_CLIP, DWRITE_MEASURING_MODE_NATURAL);
}

/* Centred caption used by the radar and the fallback HUD path. The format
 * already carries centre alignment, so the rectangle only supplies the box. */
static void draw_text(const wchar_t* s, float cx, float y, float w, UINT32 argb) {
    D2D1_RECT_F r;
    if (!s || !*s || !g_fmt) return;
    r.left = cx - w * 0.5f;
    r.top = y;
    r.right = cx + w * 0.5f;
    r.bottom = y + 18.0f;
    text_in(s, r, argb, g_fmt);
}

/* Menu palette slot as an opaque ARGB value. */
static UINT32 slot_argb(int i) {
    if (i < 0 || i >= BR_COLOR_COUNT) return 0xFFEBEBEBu;
    return 0xFF000000u | ((UINT32)g_cfg.color[i][0] << 16) |
           ((UINT32)g_cfg.color[i][1] << 8) | (UINT32)g_cfg.color[i][2];
}

/* Marker hue: relationship first, then role. Matches the radar legend so the
 * box, the blip and the label always read as the same person. */
static UINT32 color_for(const RR_PLAYER* p) {
    if (!p) return slot_argb(0);
    if (p->relationships & RR_REL_CLAN)   return 0xFFDA99FFu;
    if (p->relationships & RR_REL_POLICE) return 0xFF56FFF6u;
    if (p->relationships & RR_REL_PARTY)  return 0xFF9CDA72u;
    switch (rr_role_category(p->role)) {
    case RR_ROLE_COP:      return 0xFF5AAAFFu;
    case RR_ROLE_ROBBER:   return 0xFFFF5656u;
    case RR_ROLE_CIVILIAN: return 0xFF69E08Bu;
    case RR_ROLE_PRISONER: return 0xFFFFA442u;
    case RR_ROLE_NPC:      return 0xFFC29AFFu;
    default:               return slot_argb(0);
    }
}

/* ---- in-process menu ----------------------------------------------------- */

/* Native port of menu.html. The design frame is the same 976x640 document:
 * six-ring bevel, gradient strip, slim title bar, 84px icon rail, two-column
 * panel grid, square checkboxes, inline-value sliders, combo boxes, key binds,
 * colour swatches, status rows and the footer. Every coordinate below is a
 * CSS pixel from that page; one scale transform maps the design space onto the
 * swapchain, so painting and hit testing share the same numbers at any
 * resolution. Pages taller than the viewport scroll with the wheel. */

#define MENU_DW        976.0f
#define MENU_DH        640.0f
#define MENU_BODY_Y     38.0f
#define MENU_BODY_BOT  613.0f
#define MENU_RAIL_X      6.0f
#define MENU_RAIL_W     84.0f
#define MENU_MAIN_X     90.0f
#define MENU_MAIN_W    880.0f
#define MENU_CONTENT_X 101.0f
/* 849 = 880 main width - 11px padding each side - 9px scrollbar gutter, the
 * same content box the HTML grid gets from `scrollbar-gutter: stable`. */
#define MENU_CONTENT_W 849.0f
#define MENU_VIEW_TOP   47.0f
#define MENU_VIEW_BOT  602.0f
#define MENU_VIEW_H    555.0f
#define MENU_GRID_GAP    8.0f
#define MENU_PANEL_H2   23.0f
#define MENU_ROW_H      21.0f

#define UI_BG        0xFF171717u
#define UI_SIDEBAR   0xFF0C0C0Cu
#define UI_PANEL     0xFF171717u
#define UI_LINE      0xFF282828u
#define UI_LINE_SOFT 0xFF202020u
#define UI_TEXT      0xFFCDCDCDu
#define UI_MUTED     0xFF9D9D9Du
#define UI_DIM       0xFF5A5A5Au
#define UI_FAINT     0xFF3A3A3Au
#define UI_ACCENT    0xFFA3D41Fu
#define UI_ACCENT_D  0xFF7FA516u
#define UI_SPECIAL   0xFFB6B665u
#define UI_BLACK     0xFF0C0C0Cu
#define UI_WARN      0xFFFFB020u

static void ui_fill(float x, float y, float w, float h, UINT32 argb, float radius) {
    if (!g_d2d_ctx || !g_brush || w <= 0.0f || h <= 0.0f) return;
    D2D1_RECT_F r = D2D1::RectF(x, y, x + w, y + h);
    g_brush->SetColor(col(argb, 1.0f));
    if (radius > 0.0f) {
        float rr = radius;
        if (rr > h * 0.5f) rr = h * 0.5f;
        if (rr > w * 0.5f) rr = w * 0.5f;
        g_d2d_ctx->FillRoundedRectangle(D2D1::RoundedRect(r, rr, rr), g_brush);
    } else {
        g_d2d_ctx->FillRectangle(r, g_brush);
    }
}

static void ui_stroke(float x, float y, float w, float h, UINT32 argb,
                      float width, float radius) {
    if (!g_d2d_ctx || !g_brush || w <= 0.0f || h <= 0.0f) return;
    D2D1_RECT_F r = D2D1::RectF(x, y, x + w, y + h);
    g_brush->SetColor(col(argb, 1.0f));
    if (radius > 0.0f) {
        float rr = radius;
        if (rr > h * 0.5f) rr = h * 0.5f;
        if (rr > w * 0.5f) rr = w * 0.5f;
        g_d2d_ctx->DrawRoundedRectangle(D2D1::RoundedRect(r, rr, rr), g_brush, width);
    } else {
        g_d2d_ctx->DrawRectangle(r, g_brush, width);
    }
}

static void ui_line(float x1, float y1, float x2, float y2, UINT32 argb, float width) {
    if (!g_d2d_ctx || !g_brush) return;
    g_brush->SetColor(col(argb, 1.0f));
    g_d2d_ctx->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), g_brush, width);
}

static void ui_text(const wchar_t* s, float x, float y, float w, float h,
                    UINT32 argb, IDWriteTextFormat* f) {
    if (!f || !s || !*s || w <= 0.0f || h <= 0.0f) return;
    text_in(s, D2D1::RectF(x, y, x + w, y + h), argb, f);
}

static UINT32 ui_mix(UINT32 a, UINT32 b, float t) {
    if (t < 0.0f) t = 0.0f;
    if (t > 1.0f) t = 1.0f;
    const int ar = (a >> 16) & 0xFF, ag = (a >> 8) & 0xFF, ab = a & 0xFF;
    const int br = (b >> 16) & 0xFF, bg = (b >> 8) & 0xFF, bb = b & 0xFF;
    const int r = (int)(ar + (br - ar) * t + 0.5f);
    const int g = (int)(ag + (bg - ag) * t + 0.5f);
    const int bl = (int)(ab + (bb - ab) * t + 0.5f);
    return 0xFF000000u | ((UINT32)r << 16) | ((UINT32)g << 8) | (UINT32)bl;
}

/* Subtle CSS gradients are drawn as a handful of bands; at these sizes the
 * banding is invisible and it avoids creating a gradient brush per panel. */
static void ui_vgrad(float x, float y, float w, float h, UINT32 top, UINT32 bottom) {
    const int bands = 8;
    int i;
    for (i = 0; i < bands; ++i)
        ui_fill(x, y + h * (float)i / (float)bands, w, h / (float)bands + 0.6f,
                ui_mix(top, bottom, ((float)i + 0.5f) / (float)bands), 0.0f);
}

static float ui_text_w(const wchar_t* s, IDWriteTextFormat* f) {
    IDWriteTextLayout* tl = NULL;
    DWRITE_TEXT_METRICS m;
    if (!s || !*s || !f || !g_dw) return 0.0f;
    if (FAILED(g_dw->CreateTextLayout(s, (UINT32)wcslen(s), f, 4096.0f, 64.0f, &tl)) || !tl)
        return 0.0f;
    m = DWRITE_TEXT_METRICS();
    tl->GetMetrics(&m);
    tl->Release();
    return m.width;
}

/* Height of a wrapped note. DirectWrite gives the real number once the device
 * exists; the character estimate covers the frame before the first Present. */
static float ui_note_h(const wchar_t* s, float w) {
    IDWriteTextLayout* tl = NULL;
    DWRITE_TEXT_METRICS m;
    int n;
    if (!s || !*s) return 0.0f;
    n = (int)wcslen(s);
    if (g_dw && g_fmt_note && w > 16.0f) {
        if (SUCCEEDED(g_dw->CreateTextLayout(s, (UINT32)n, g_fmt_note, w, 2000.0f, &tl)) && tl) {
            m = DWRITE_TEXT_METRICS();
            tl->GetMetrics(&m);
            tl->Release();
            if (m.height > 0.0f) return m.height;
        }
    }
    {
        const int per = (int)(w / 5.2f);
        const int lines = (per > 0) ? (n + per - 1) / per : 1;
        return (float)lines * 13.8f;
    }
}

static void ui_note_draw(const wchar_t* s, float x, float y, float w, float h) {
    IDWriteTextLayout* tl = NULL;
    if (!s || !*s || !g_fmt_note || !g_dw || !g_d2d_ctx || !g_brush) return;
    if (FAILED(g_dw->CreateTextLayout(s, (UINT32)wcslen(s), g_fmt_note, w, h, &tl)) || !tl)
        return;
    g_brush->SetColor(col(0xFF6A6A6A, 1.0f));
    g_d2d_ctx->DrawTextLayout(D2D1::Point2F(x, y), tl, g_brush,
                              D2D1_DRAW_TEXT_OPTIONS_CLIP);
    tl->Release();
}

static const wchar_t* key_label(int vk, wchar_t* buf, size_t cap) {
    switch (vk) {
    case 0:            return L"none";
    case VK_LBUTTON:   return L"mouse1";
    case VK_RBUTTON:   return L"mouse2";
    case VK_MBUTTON:   return L"mouse3";
    case VK_XBUTTON1:  return L"mouse4";
    case VK_XBUTTON2:  return L"mouse5";
    case VK_SHIFT:     return L"shift";
    case VK_CONTROL:   return L"ctrl";
    case VK_MENU:      return L"alt";
    case VK_SPACE:     return L"space";
    case VK_TAB:       return L"tab";
    case VK_RETURN:    return L"enter";
    case VK_ESCAPE:    return L"escape";
    default: break;
    }
    if (vk >= VK_F1 && vk <= VK_F12) {
        _snwprintf_s(buf, cap, _TRUNCATE, L"F%d", vk - VK_F1 + 1);
        return buf;
    }
    if (vk >= 'A' && vk <= 'Z') {
        _snwprintf_s(buf, cap, _TRUNCATE, L"%c", (wchar_t)(vk - 'A' + 'a'));
        return buf;
    }
    if (vk >= '0' && vk <= '9') {
        _snwprintf_s(buf, cap, _TRUNCATE, L"%c", (wchar_t)vk);
        return buf;
    }
    _snwprintf_s(buf, cap, _TRUNCATE, L"vk%02X", vk);
    return buf;
}

static const wchar_t* const g_bone_names[RR_AIM_GROUP_COUNT] = {
    L"Head", L"Neck & shoulders", L"Chest & spine", L"Pelvis & hips",
    L"Closest body joint", L"Arms", L"Legs", L"Face",
    L"Hands & fingers", L"Feet & toes"
};

static const wchar_t* const g_price_names[3] = {
    L"NPC sale price", L"Base price", L"NPC + base price"
};

static const wchar_t* const g_page_title[6] = {
    L"PLAYERS", L"LABELS", L"LOOT", L"AIM", L"RADAR", L"COLORS"
};

static const wchar_t* const g_page_sub[6] = {
    L"What the overlay draws around other characters, and how it decides who counts as friendly.",
    L"Text attached to each marker. Every line costs vertical space, so enable only what you read mid-fight.",
    L"World items, containers and nodes, filtered by rarity.",
    L"Moves the mouse toward a joint inside the FOV circle, using the same camera as the ESP.",
    L"A top-down plot centred on you. The top of the circle is where you are looking.",
    L"Marker palette. Role colours follow the character's role; the slots below are the shared ones."
};

/* ---- widget records and layout ------------------------------------------- */

enum {
    HIT_TOGGLE = 1, HIT_SLIDER, HIT_COMBO, HIT_KEY, HIT_SWATCH,
    HIT_TAB, HIT_SAVE, HIT_LOAD, HIT_CLOSE
};

typedef struct {
    int kind;
    float x, y, w, h;
    int* value;
    int invert;
    int lo, hi, step, mul;
    const wchar_t* unit;
    const wchar_t* const* items;
    int count;
    int index;
    int rebind;
    float track_x, track_w;
} MENU_HIT;

#define MENU_MAX_HITS 160
static MENU_HIT g_hits[MENU_MAX_HITS];
static int g_hit_count;

typedef struct {
    int page;
    int draw;
    int record;
    float scroll;
    float col_x[2], col_y[2], col_w;
    float px, py, pw;
    float bx, bw;
    float cy;
    float chip_x, chip_y;
} MENU_LAYOUT;

static MENU_HIT* menu_hit_add(int kind, float x, float y, float w, float h) {
    MENU_HIT* hit;
    if (g_hit_count >= MENU_MAX_HITS) return NULL;
    hit = &g_hits[g_hit_count++];
    memset(hit, 0, sizeof *hit);
    hit->kind = kind;
    hit->x = x;
    hit->y = y;
    hit->w = w;
    hit->h = h;
    return hit;
}

static int point_in(float x, float y, float rx, float ry, float rw, float rh) {
    return x >= rx && x <= rx + rw && y >= ry && y <= ry + rh;
}

static void draw_checkbox(float x, float y, int on, int hot) {
    const UINT32 top = on ? 0xFFB6E62Au : (hot ? 0xFF555555u : 0xFF4D4D4Du);
    const UINT32 bot = on ? 0xFF7FA516u : (hot ? 0xFF373737u : 0xFF2F2F2Fu);
    ui_vgrad(x, y, 9.0f, 9.0f, top, bot);
    ui_stroke(x + 0.5f, y + 0.5f, 8.0f, 8.0f, UI_BLACK, 1.0f, 0.0f);
}

static void draw_tri_down(float cx, float cy, UINT32 argb) {
    ui_line(cx - 3.0f, cy - 2.0f, cx + 3.0f, cy - 2.0f, argb, 1.2f);
    ui_line(cx - 2.5f, cy - 1.0f, cx + 2.5f, cy - 1.0f, argb, 1.2f);
    ui_line(cx - 2.0f, cy, cx + 2.0f, cy, argb, 1.2f);
    ui_line(cx - 1.5f, cy + 1.0f, cx + 1.5f, cy + 1.0f, argb, 1.2f);
    ui_line(cx - 1.0f, cy + 2.0f, cx + 1.0f, cy + 2.0f, argb, 1.2f);
}

static void row_toggle(MENU_LAYOUT* l, const wchar_t* label, int* value,
                       int invert, int special) {
    const float x = l->bx, y = l->cy, w = l->bw, h = MENU_ROW_H;
    const int on = ((*value != 0) ^ (invert != 0)) ? 1 : 0;
    if (l->draw) {
        draw_checkbox(x, y + (h - 9.0f) * 0.5f, on, 0);
        ui_text(label, x + 16.0f, y, w - 16.0f, h,
                special ? UI_SPECIAL : UI_TEXT, g_fmt_ui);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_TOGGLE, x, y, w, h);
        if (hit) {
            hit->value = value;
            hit->invert = invert;
        }
    }
    l->cy += h;
}

static void row_slider(MENU_LAYOUT* l, const wchar_t* label, int* value,
                       int lo, int hi, int step, int mul, const wchar_t* unit) {
    const float x = l->bx, y = l->cy, w = l->bw;
    const float bar_y = y + 20.0f, bar_h = 11.0f;
    const int stored = *value;
    int shown = mul > 1 ? stored / mul : stored;
    float frac;
    wchar_t out[32];

    if (shown < lo) shown = lo;
    if (shown > hi) shown = hi;
    frac = (hi > lo) ? (float)(shown - lo) / (float)(hi - lo) : 0.0f;
    _snwprintf_s(out, 32, _TRUNCATE, L"%d%s", shown, unit ? unit : L"");

    if (l->draw) {
        ui_text(label, x, y + 2.0f, w, 15.0f, UI_TEXT, g_fmt_ui);
        ui_vgrad(x, bar_y, w, bar_h, 0xFF484848u, 0xFF343434u);
        if (frac > 0.0f)
            ui_fill(x + 1.0f, bar_y + 1.0f, (w - 2.0f) * frac, bar_h - 2.0f,
                    UI_ACCENT, 0.0f);
        ui_stroke(x + 0.5f, bar_y + 0.5f, w - 1.0f, bar_h - 1.0f,
                  UI_BLACK, 1.0f, 0.0f);
        ui_text(out, x + w - 62.0f, bar_y + 1.0f, 56.0f, bar_h - 1.0f,
                0xFF000000u, g_fmt_uiv);
        ui_text(out, x + w - 62.0f, bar_y, 56.0f, bar_h - 1.0f,
                0xFFFFFFFFu, g_fmt_uiv);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_SLIDER, x, bar_y, w, bar_h);
        if (hit) {
            hit->value = value;
            hit->lo = lo;
            hit->hi = hi;
            hit->step = step > 0 ? step : 1;
            hit->mul = mul > 0 ? mul : 1;
            hit->unit = unit;
            hit->track_x = x;
            hit->track_w = w;
        }
    }
    l->cy += 35.0f;
}

static void row_combo(MENU_LAYOUT* l, const wchar_t* label, int* value,
                      const wchar_t* const* items, int count) {
    const float x = l->bx, y = l->cy, w = l->bw;
    const float cy = y + 20.0f, ch = 21.0f;
    int selected = *value;
    if (selected < 0 || selected >= count) selected = 0;
    if (l->draw) {
        ui_text(label, x, y + 2.0f, w, 15.0f, UI_TEXT, g_fmt_ui);
        ui_vgrad(x, cy, w, ch, 0xFF242424u, 0xFF1E1E1Eu);
        ui_stroke(x + 0.5f, cy + 0.5f, w - 1.0f, ch - 1.0f, UI_BLACK, 1.0f, 0.0f);
        ui_text(items[selected], x + 6.0f, cy, w - 26.0f, ch, UI_MUTED, g_fmt_combo);
        draw_tri_down(x + w - 10.0f, cy + ch * 0.5f, UI_MUTED);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_COMBO, x, cy, w, ch);
        if (hit) {
            hit->value = value;
            hit->items = items;
            hit->count = count;
        }
    }
    l->cy += 45.0f;
}

static void row_key(MENU_LAYOUT* l, const wchar_t* label, int* value, int rebind) {
    const float x = l->bx, y = l->cy, w = l->bw;
    const float kw = 96.0f, kh = 21.0f;
    const float kx = x + w - kw;
    const int armed = (g_menu_rebind == rebind);
    wchar_t kb[32];
    if (l->draw) {
        ui_text(label, x, y, w - kw - 10.0f, 27.0f, UI_TEXT, g_fmt_ui);
        ui_vgrad(kx, y + 3.0f, kw, kh, armed ? 0xFF1A1C12u : 0xFF242424u,
                 armed ? 0xFF16180Fu : 0xFF1E1E1Eu);
        ui_stroke(kx + 0.5f, y + 3.5f, kw - 1.0f, kh - 1.0f,
                  armed ? 0xFF33440Au : UI_BLACK, 1.0f, 0.0f);
        ui_text(armed ? L"press key" : key_label(*value, kb, 32),
                kx, y + 3.0f, kw, kh, armed ? UI_ACCENT : UI_TEXT, g_fmt_bind);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_KEY, kx, y + 3.0f, kw, kh);
        if (hit) {
            hit->value = value;
            hit->rebind = rebind;
        }
    }
    l->cy += 27.0f;
}

static void row_swatch(MENU_LAYOUT* l, const wchar_t* label, int index) {
    const float x = l->bx, y = l->cy, w = l->bw, h = 26.0f;
    const float sx = x + w - 26.0f, sy = y + (h - 17.0f) * 0.5f;
    unsigned char* c = g_cfg.color[index];
    wchar_t hex[16];
    if (l->draw) {
        ui_text(label, x, y, w - 34.0f, 15.0f, UI_TEXT, g_fmt_ui);
        _snwprintf_s(hex, 16, _TRUNCATE, L"#%02X%02X%02X", c[0], c[1], c[2]);
        ui_text(hex, x, y + 12.0f, w - 34.0f, 12.0f, UI_FAINT, g_fmt_hex);
        ui_fill(sx + 1.0f, sy + 1.0f, 24.0f, 15.0f,
                0xFF000000u | ((UINT32)c[0] << 16) | ((UINT32)c[1] << 8) | c[2], 0.0f);
        ui_stroke(sx + 0.5f, sy + 0.5f, 25.0f, 16.0f, UI_BLACK, 1.0f, 0.0f);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_SWATCH, x, y, w, h);
        if (hit) hit->index = index;
    }
    l->cy += h;
}

static void chips_begin(MENU_LAYOUT* l) {
    l->chip_x = l->bx;
    l->chip_y = l->cy;
}

static void row_chip(MENU_LAYOUT* l, const wchar_t* label, int* value, int invert) {
    const float gap_x = 11.0f;
    const float tw = ui_text_w(label, g_fmt_ui);
    const float w = 15.0f + (tw > 8.0f ? tw : 40.0f);
    const float h = 15.0f;
    const int on = ((*value != 0) ^ (invert != 0)) ? 1 : 0;
    if (l->chip_x > l->bx && l->chip_x + w > l->bx + l->bw) {
        l->chip_x = l->bx;
        l->chip_y += h + 4.0f;
    }
    if (l->draw) {
        draw_checkbox(l->chip_x, l->chip_y + 3.0f, on, 0);
        ui_text(label, l->chip_x + 15.0f, l->chip_y, w - 15.0f, h, UI_TEXT, g_fmt_ui);
    }
    if (l->record) {
        MENU_HIT* hit = menu_hit_add(HIT_TOGGLE, l->chip_x, l->chip_y, w, h);
        if (hit) {
            hit->value = value;
            hit->invert = invert;
        }
    }
    l->chip_x += w + gap_x;
}

static void chips_end(MENU_LAYOUT* l) {
    l->cy = l->chip_y + 15.0f + 8.0f;
}

typedef struct { const wchar_t* label; UINT32 color; } MENU_LEGEND;

static void legend_grid(MENU_LAYOUT* l, const MENU_LEGEND* items, int count, int cols) {
    const float gap = 12.0f;
    const float row_h = 14.0f;
    const float col_w = (l->bw - gap * (float)(cols - 1)) / (float)cols;
    int i, rows = (count + cols - 1) / cols;
    if (l->draw) {
        for (i = 0; i < count; ++i) {
            const float x = l->bx + (float)(i % cols) * (col_w + gap);
            const float y = l->cy + (float)(i / cols) * (row_h + 3.0f);
            g_brush->SetColor(col(items[i].color, 1.0f));
            g_d2d_ctx->FillEllipse(
                D2D1::Ellipse(D2D1::Point2F(x + 3.0f, y + 6.5f), 3.0f, 3.0f), g_brush);
            ui_text(items[i].label, x + 12.0f, y, col_w - 12.0f, row_h,
                    UI_MUTED, g_fmt_small);
        }
    }
    l->cy += (float)rows * row_h + (float)(rows > 0 ? rows - 1 : 0) * 3.0f;
}

static void row_status(MENU_LAYOUT* l, const wchar_t* label, const wchar_t* value, int warn) {
    const float x = l->bx, y = l->cy, w = l->bw;
    if (l->draw) {
        ui_line(x, y + 4.0f, x + w, y + 4.0f, UI_LINE_SOFT, 1.0f);
        ui_text(label, x, y + 9.0f, w * 0.6f, 14.0f, 0xFF7A7A7Au, g_fmt_small);
        ui_text(value, x + w * 0.4f, y + 9.0f, w * 0.6f, 14.0f,
                warn ? UI_WARN : UI_TEXT, g_fmt_small_r);
    }
    l->cy += 24.0f;
}

/* ---- pages --------------------------------------------------------------- */

typedef void (*MENU_BODY)(MENU_LAYOUT* l);

static void panel_build(MENU_LAYOUT* l, int col, const wchar_t* title,
                        MENU_BODY body, const wchar_t* note) {
    const float x = l->col_x[col], y = l->col_y[col], w = l->col_w;
    const int old_draw = l->draw, old_record = l->record;
    float rows_end, note_h = 0.0f, bottom, ph;

    l->px = x; l->py = y; l->pw = w;
    l->bx = x + 10.0f; l->bw = w - 20.0f;
    l->cy = y + 1.0f + MENU_PANEL_H2 + 5.0f;
    l->draw = 0; l->record = 0;
    body(l);
    rows_end = l->cy + 7.0f;
    if (note) note_h = ui_note_h(note, w - 20.0f);
    bottom = rows_end + (note ? 1.0f + 5.0f + note_h + 8.0f : 1.0f);
    ph = bottom - y;

    if (old_draw) {
        ui_fill(x, y, w, ph, UI_PANEL, 0.0f);
        ui_stroke(x + 0.5f, y + 0.5f, w - 1.0f, ph - 1.0f, UI_LINE, 1.0f, 0.0f);
        ui_stroke(x + 1.5f, y + 1.5f, w - 3.0f, ph - 3.0f, 0xFF000000u, 1.0f, 0.0f);
        ui_vgrad(x + 1.0f, y + 1.0f, w - 2.0f, MENU_PANEL_H2,
                 0xFF1F1F1Fu, 0xFF171717u);
        ui_line(x + 1.0f, y + 1.0f + MENU_PANEL_H2 - 0.5f,
                x + w - 1.0f, y + 1.0f + MENU_PANEL_H2 - 0.5f, UI_LINE_SOFT, 1.0f);
        ui_text(title, x + 10.0f, y + 1.0f, w - 28.0f, MENU_PANEL_H2,
                UI_TEXT, g_fmt_h2);
        draw_tri_down(x + w - 11.0f, y + 1.0f + MENU_PANEL_H2 * 0.5f, 0xFF6A6A6Au);
    }

    l->draw = old_draw;
    l->record = old_record;
    l->bx = x + 10.0f; l->bw = w - 20.0f;
    l->cy = y + 1.0f + MENU_PANEL_H2 + 5.0f;
    body(l);

    if (note && old_draw) {
        ui_line(x + 10.0f, rows_end, x + w - 10.0f, rows_end, UI_LINE_SOFT, 1.0f);
        ui_note_draw(note, x + 10.0f, rows_end + 6.0f, w - 20.0f, note_h);
    }

    l->col_y[col] = y + ph + MENU_GRID_GAP;
    l->draw = old_draw;
    l->record = old_record;
    l->px = 0.0f; l->py = 0.0f; l->pw = 0.0f;
}

static void page_players(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Visibility", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Enable overlay", &g_cfg.esp, 0, 0);
        row_toggle(p, L"Show own character", &g_cfg.show_self, 0, 0);
        row_toggle(p, L"Clan members", &g_cfg.show_clan, 0, 0);
        row_toggle(p, L"Party teammates", &g_cfg.show_party, 0, 0);
        row_toggle(p, L"Police coworkers", &g_cfg.show_police, 0, 0);
        row_toggle(p, L"NPC", &g_cfg.show_npcs, 0, 0);
        row_toggle(p, L"Cops", &g_cfg.show_cops, 0, 0);
        row_toggle(p, L"Criminals", &g_cfg.show_robbers, 0, 0);
        row_toggle(p, L"Civilian", &g_cfg.show_civilians, 0, 0);
        row_toggle(p, L"Prisoners", &g_cfg.show_prisoners, 0, 0);
    }, L"Cops blue, civilians green, criminals red, prisoners orange. NPC visibility is filtered separately.");

    panel_build(l, 0, L"Rendering", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Boxes", &g_cfg.boxes, 0, 0);
        row_toggle(p, L"Skeleton", &g_cfg.skeleton, 0, 0);
        row_toggle(p, L"Head marker", &g_cfg.show_head, 0, 0);
        row_toggle(p, L"Chams", &g_cfg.cham_on, 0, 0);
    }, NULL);

    panel_build(l, 1, L"Vehicles", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Vehicle chams", &g_cfg.vehicle_chams, 0, 0);
        row_toggle(p, L"Vehicle markers", &g_cfg.vehicle_markers, 0, 0);
        row_toggle(p, L"Vehicle occupants", &g_cfg.vehicle_occupants, 0, 0);
        row_toggle(p, L"Vehicle owner", &g_cfg.vehicle_owner, 0, 0);
    }, L"Seated characters use the vehicle transform; skeletons are suppressed in a car.");

    panel_build(l, 1, L"Ranges", [](MENU_LAYOUT* p) {
        row_slider(p, L"ESP range", &g_cfg.max_dist, 0, 2000, 10, 100, L" m");
        row_slider(p, L"Skeleton range", &g_cfg.skel_dist, 0, 2000, 10, 100, L" m");
        row_slider(p, L"Box thickness", &g_cfg.line_w, 1, 4, 1, 1, L" px");
        row_slider(p, L"Label range", &g_cfg.esp_text_dist, 0, 2000, 10, 100, L" m");
    }, NULL);
}

static void page_labels(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Text lines", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Nicknames", &g_cfg.names, 0, 0);
        row_toggle(p, L"Weapon names", &g_cfg.show_weapon, 0, 0);
        row_toggle(p, L"Weapon icons", &g_cfg.esp_weapon_icon, 0, 0);
        row_toggle(p, L"Weapon MK level", &g_cfg.esp_weapon_mk, 0, 0);
        row_toggle(p, L"Role labels", &g_cfg.esp_role_label, 0, 0);
        row_toggle(p, L"Distance", &g_cfg.distance, 0, 0);
        row_toggle(p, L"Armor shield", &g_cfg.show_armor, 0, 0);
        row_toggle(p, L"Crouching", &g_cfg.show_crouch, 0, 0);
        row_toggle(p, L"Health bar", &g_cfg.health, 0, 0);
    }, NULL);

    panel_build(l, 1, L"Preview", [](MENU_LAYOUT* p) {
        static const MENU_LEGEND items[3] = {
            { L"Known nickname above the role label", 0xFF9D9D9Du },
            { L"Weapon icon/name below; armor shield on the left", 0xFFFFB020u },
            { L"Distance in metres", 0xFFA3D41Fu }
        };
        legend_grid(p, items, 3, 1);
    }, L"Distance is measured from the camera, matching what the game reports, not from the character root.");
}

static void page_loot(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Sources", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Loot ESP", &g_cfg.loot, 0, 0);
        row_toggle(p, L"Loot nodes", &g_cfg.loot_nodes, 0, 0);
        row_toggle(p, L"Containers", &g_cfg.containers, 0, 0);
        row_toggle(p, L"Doors", &g_cfg.doors, 0, 0);
        row_toggle(p, L"Dropped loot", &g_cfg.dropped, 0, 0);
        row_toggle(p, L"Vehicle loot", &g_cfg.vehicle_loot, 0, 0);
    }, NULL);

    panel_build(l, 0, L"Reveal", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Insta loot", &g_cfg.insta_loot, 0, 1);
    }, L"Skips the per-cell reveal animation. Client-side; the game still runs its own slot update.");

    panel_build(l, 0, L"Auto loot", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Auto loot", &g_cfg.autoloot, 0, 0);
        row_slider(p, L"Loot range", &g_cfg.autoloot_range, 2, 50, 1, 1, L" m");
        row_key(p, L"Interact key", &g_cfg.autoloot_key, 3);
    }, L"Holds the interact key while a container or body is in reach and writes loot inside the range.");

    panel_build(l, 1, L"Item prices", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Show prices", &g_cfg.prices, 0, 0);
        row_combo(p, L"Price source", &g_cfg.price_source, g_price_names, 3);
    }, NULL);

    panel_build(l, 1, L"Rarity filter", [](MENU_LAYOUT* p) {
        chips_begin(p);
        row_chip(p, L"No rarity", &g_cfg.loot_tiers[0], 0);
        row_chip(p, L"Common", &g_cfg.loot_tiers[1], 0);
        row_chip(p, L"Uncommon", &g_cfg.loot_tiers[2], 0);
        row_chip(p, L"Rare", &g_cfg.loot_tiers[3], 0);
        row_chip(p, L"Epic", &g_cfg.loot_tiers[4], 0);
        row_chip(p, L"Legendary", &g_cfg.loot_tiers[5], 0);
        row_chip(p, L"Exotic", &g_cfg.loot_tiers[6], 0);
        chips_end(p);
    }, L"Unchecking a tier hides it everywhere it is drawn, including dropped and vehicle loot.");
}

static void page_aim(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Targeting", [](MENU_LAYOUT* p) {
        const int los = br_get()->telem_los_state;
        row_toggle(p, L"Aimbot", &g_cfg.aim, 0, 0);
        row_toggle(p, L"Require fire held", &g_cfg.aim_fire, 0, 0);
        row_toggle(p, L"Draw FOV circle", &g_cfg.fov_circle, 0, 0);
        row_toggle(p, L"Visible only", &g_cfg.aim_los, 0, 0);
        row_toggle(p, L"Legit mode", &g_cfg.aim_legit, 0, 0);
        row_toggle(p, L"Nearest target", &g_cfg.aim_nearest_target, 0, 0);
        row_toggle(p, L"Nearest body part", &g_cfg.aim_nearest_body, 0, 0);
        row_toggle(p, L"Camera steering", &g_cfg.aim_mode, 0, 0);
        row_toggle(p, L"Target clan members", &g_cfg.ign_clan, 1, 0);
        row_toggle(p, L"Target police coworkers", &g_cfg.ign_police, 1, 0);
        row_toggle(p, L"Target party teammates", &g_cfg.ign_party, 1, 0);
        row_toggle(p, L"Ignore downed players", &g_cfg.ign_prone, 0, 0);
        row_toggle(p, L"Ignore dead bodies", &g_cfg.ign_dead, 0, 0);
        row_toggle(p, L"Ignore civilians", &g_cfg.ign_civilian, 0, 0);
        row_status(p, L"Collision data",
                   los >= 2 ? L"Ready" : los == 1 ? L"Loading" : L"Off", los < 2);
    }, NULL);

    panel_build(l, 0, L"Silent Aim", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Redirect shots", &g_cfg.silent, 0, 0);
        row_slider(p, L"Headshot chance", &g_cfg.silent_head, 0, 100, 5, 1, L"%");
        row_slider(p, L"Auto fire interval", &g_cfg.silent_fire_ms, 0, 1000, 10, 1, L" ms");
    }, L"Bends the shot to the target without moving the view. Uses the Aimbot tab's hold key, FOV and range. The rest of the shots go to the chest; a blocked head falls back to the chest. While the hold key is down a click is sent every interval (0 ms disables auto fire).");

    panel_build(l, 0, L"TriggerBot", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Enable TriggerBot", &g_cfg.trigger, 0, 0);
        row_toggle(p, L"Head only", &g_cfg.trigger_head, 0, 0);
        row_key(p, L"Hold key", &g_cfg.trigger_key, 2);
        row_slider(p, L"Reaction delay", &g_cfg.trigger_delay, 0, 300, 1, 1, L" ms");
        row_slider(p, L"Aim tolerance", &g_cfg.trigger_fov, 1, 80, 1, 1, L" px");
        row_toggle(p, L"Require clear line of sight", &g_cfg.trigger_los, 0, 0);
        row_toggle(p, L"Target clan members", &g_cfg.trig_ign_clan, 1, 0);
        row_toggle(p, L"Target police coworkers", &g_cfg.trig_ign_police, 1, 0);
        row_toggle(p, L"Target party teammates", &g_cfg.trig_ign_party, 1, 0);
    }, L"The test is the crosshair, not a ray. Line of sight needs captured collision data, so a fresh session can stay silent for the first second.");

    panel_build(l, 1, L"Control", [](MENU_LAYOUT* p) {
        row_combo(p, L"Target group", &g_cfg.aim_bone, g_bone_names, RR_AIM_GROUP_COUNT);
        row_key(p, L"Hold key", &g_cfg.aim_key, 1);
        row_slider(p, L"FOV radius", &g_cfg.aim_fov, 10, 300, 1, 1, L" px");
        row_slider(p, L"Smoothing", &g_cfg.aim_smooth, 1, 100, 1, 1, L"%");
        row_slider(p, L"Aim range", &g_cfg.aim_dist, 0, 1000, 10, 1, L" m");
    }, NULL);

    panel_build(l, 1, L"Humanization", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Humanize", &g_cfg.aim_humanize, 0, 0);
        row_slider(p, L"Strength", &g_cfg.aim_humanize_strength, 0, 100, 1, 1, L"%");
        row_slider(p, L"Speed", &g_cfg.aim_humanize_speed, 1, 100, 1, 1, L"%");
        row_toggle(p, L"Randomize bones", &g_cfg.aim_bone_random, 0, 0);
        row_slider(p, L"Bone change interval", &g_cfg.aim_bone_interval, 50, 2000, 50, 1, L" ms");
    }, L"Wobble stays inside the target body. Bone randomization picks a stable joint and changes it on the interval, so aim does not hop every frame.");

    panel_build(l, 1, L"Weapon Spread", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Show spread / movement penalty", &g_cfg.show_spread, 0, 0);
    }, L"Yellow: approximate weapon spread. Red: movement and airborne penalties. Read-only display.");
}

static void page_radar(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Settings", [](MENU_LAYOUT* p) {
        row_toggle(p, L"Show radar", &g_cfg.radar, 0, 0);
        row_toggle(p, L"Include world markers", &g_cfg.radar_world, 0, 0);
        row_slider(p, L"Radar range", &g_cfg.radar_range, 25, 500, 5, 1, L" m");
    }, L"The outer ring marks the selected range. The centre arrow is you; downed players are drawn as hollow dots.");

    panel_build(l, 1, L"Legend", [](MENU_LAYOUT* p) {
        static const MENU_LEGEND items[11] = {
            { L"Clan", 0xFFDA99FFu },
            { L"Police coworkers", 0xFF56FFF6u },
            { L"Police", 0xFF5AAAFFu },
            { L"Robbers", 0xFFFF5656u },
            { L"Loose items", 0xFFEBEBEBu },
            { L"Loot nodes", 0xFFC99BFFu },
            { L"Containers", 0xFFFFBE5Cu },
            { L"Doors", 0xFFC8C8C8u },
            { L"Dropped loot", 0xFF6FE891u },
            { L"Vehicle loot", 0xFF69B2FFu },
            { L"Vehicles", 0xFFFFD66Eu }
        };
        legend_grid(p, items, 11, 2);
    }, L"The visibility switches on the Players page also apply here.");
}

static void page_colors(MENU_LAYOUT* l) {
    panel_build(l, 0, L"Markers", [](MENU_LAYOUT* p) {
        row_swatch(p, L"Default marker", 0);
        row_swatch(p, L"Downed marker", 5);
        row_swatch(p, L"Name", 6);
    }, NULL);

    panel_build(l, 0, L"Interface", [](MENU_LAYOUT* p) {
        row_key(p, L"Menu key", &g_cfg.menu_key, 5);
        row_key(p, L"Overlay key", &g_cfg.insert_key, 6);
    }, L"Keys are polled by this panel; the game does not see them while the menu is open.");

    panel_build(l, 1, L"Labels & reticle", [](MENU_LAYOUT* p) {
        row_swatch(p, L"Weapon", 7);
        row_swatch(p, L"Distance", 8);
        row_swatch(p, L"Armor", 9);
        row_swatch(p, L"Aim circle", 14);
    }, NULL);
}

static void draw_page_head(int page, float y) {
    const float tw = ui_text_w(g_page_title[page], g_fmt_big);
    ui_text(g_page_title[page], MENU_CONTENT_X, y + 1.0f, MENU_CONTENT_W, 16.0f,
            0xFFD2D2D2u, g_fmt_big);
    ui_text(g_page_sub[page], MENU_CONTENT_X + tw + 9.0f, y + 2.0f,
            MENU_CONTENT_W - tw - 9.0f, 14.0f, UI_DIM, g_fmt_small);
}

static float menu_page_build(int page, float scroll, int draw, int record) {
    MENU_LAYOUT l;
    float base, bottom;

    memset(&l, 0, sizeof l);
    l.page = page;
    l.draw = draw;
    l.record = record;
    l.scroll = scroll;
    l.col_w = (MENU_CONTENT_W - MENU_GRID_GAP) * 0.5f;
    l.col_x[0] = MENU_CONTENT_X;
    l.col_x[1] = MENU_CONTENT_X + l.col_w + MENU_GRID_GAP;
    g_hit_count = 0;

    base = MENU_VIEW_TOP - scroll;
    if (draw) draw_page_head(page, base);
    l.col_y[0] = l.col_y[1] = base + 23.0f;

    switch (page) {
    case 0: page_players(&l); break;
    case 1: page_labels(&l); break;
    case 2: page_loot(&l); break;
    case 3: page_aim(&l); break;
    case 4: page_radar(&l); break;
    default: page_colors(&l); break;
    }

    bottom = l.col_y[0] > l.col_y[1] ? l.col_y[0] : l.col_y[1];
    return bottom - (base + 23.0f) + 23.0f;
}

/* ---- panel geometry, pointer and shared state ---------------------------- */

typedef struct { float x, y, w, h, scale; } MENU_GEO;

static float g_menu_scroll[6];
static float g_menu_content_h = 0.0f;
static int   g_menu_drag_hit = -1;
static int   g_menu_scroll_drag = 0;
static float g_menu_scroll_grab = 0.0f;
static int   g_menu_popup = -1;
static wchar_t g_menu_toast[72];
static DWORD g_menu_toast_at = 0;

static MENU_GEO menu_geo(float W, float H) {
    MENU_GEO g;
    /* 1:1 at 1080p: the design space is the same 976x640 document the WebView
     * renders, so the native panel matches the HTML pixel for pixel on the
     * common desktop resolution and scales uniformly elsewhere. */
    float s = H / 1080.0f;
    if (s < 0.66f) s = 0.66f;
    if (s > 2.2f) s = 2.2f;
    if (MENU_DW * s > W - 24.0f) s = (W - 24.0f) / MENU_DW;
    if (s < 0.5f) s = 0.5f;
    g.scale = s;
    g.w = MENU_DW * s;
    g.h = MENU_DH * s;
    if (g_cfg.menu_x >= 0 && g_cfg.menu_y >= 0) {
        g.x = (float)g_cfg.menu_x;
        g.y = (float)g_cfg.menu_y;
    } else {
        g.x = (W - g.w) * 0.5f;
        g.y = (H - g.h) * 0.5f;
    }
    if (g.x > W - g.w - 8.0f) g.x = W - g.w - 8.0f;
    if (g.y > H - g.h - 8.0f) g.y = H - g.h - 8.0f;
    if (g.x < 8.0f) g.x = 8.0f;
    if (g.y < 8.0f) g.y = 8.0f;
    return g;
}

static int menu_cursor(float* out_x, float* out_y) {
    POINT pt;
    RECT rc;
    if (!g_game_hwnd || !IsWindow(g_game_hwnd)) return 0;
    if (g_vw < 64.0f || g_vh < 64.0f) return 0;
    if (!GetCursorPos(&pt)) return 0;
    if (!GetClientRect(g_game_hwnd, &rc)) return 0;
    if (!ScreenToClient(g_game_hwnd, &pt)) return 0;
    {
        const float cw = (float)(rc.right - rc.left);
        const float ch = (float)(rc.bottom - rc.top);
        if (cw < 1.0f || ch < 1.0f) return 0;
        *out_x = (float)pt.x * (g_vw / cw);
        *out_y = (float)pt.y * (g_vh / ch);
    }
    return 1;
}

typedef struct { float save_x, load_x, close_x, pill_x, y, pill_w; } MENU_HEADER;

static MENU_HEADER menu_header_layout(void) {
    MENU_HEADER h;
    h.y = 15.0f;
    h.close_x = 949.0f;
    h.load_x = 903.0f;
    h.save_x = 857.0f;
    h.pill_w = 78.0f;
    h.pill_x = h.save_x - 8.0f - h.pill_w;
    return h;
}

static void menu_toast_set(const wchar_t* s) {
    wcsncpy_s(g_menu_toast, 72, s, _TRUNCATE);
    g_menu_toast_at = GetTickCount() + 1800u;
}

static void menu_save_all(void) {
    cfg_apply();
    cfg_save();
}

static void menu_close_panel(void) {
    if (!g_menu_open) return;
    g_menu_open = 0;
    if (g_menu_clip_saved && rr_gate_foreground()) ClipCursor(&g_menu_clip);
    g_menu_clip_saved = 0;
    /* Save unconditionally: closing while a slider or a bind was still being
     * edited used to drop the value because only a window drag wrote the ini. */
    menu_save_all();
    g_menu_win_drag = 0;
    g_menu_win_moved = 0;
    g_menu_rebind = 0;
    g_menu_drag_hit = -1;
    g_menu_popup = -1;
    g_menu_lmb = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    cfg_apply();
    rr_gate_set_open(0);
    ilog("menu: closed");
}

static int menu_scroll_max(float content_h) {
    const float maxs = content_h - MENU_VIEW_H;
    return maxs > 0.0f ? (int)(maxs + 0.5f) : 0;
}

/* Combo/colour popup geometry, shared by painting and the click test. */
static int menu_popup_geo(MENU_HIT* hit, float* px, float* py, float* pw,
                          float* ph, float* item_h, int* cols, int* rows) {
    if (!hit) return 0;
    if (hit->kind == HIT_COMBO) {
        *item_h = 21.0f;
        *cols = 1;
        *rows = hit->count;
        *pw = hit->w;
        *ph = (float)hit->count * 21.0f + 2.0f;
        *px = hit->x;
        *py = hit->y + hit->h + 2.0f;
        if (*py + *ph > MENU_DH - 8.0f) *py = hit->y - *ph - 2.0f;
        if (*py < 8.0f) *py = 8.0f;
        if (*px + *pw > MENU_DW - 8.0f) *px = MENU_DW - 8.0f - *pw;
        if (*px < 8.0f) *px = 8.0f;
        return 1;
    }
    if (hit->kind == HIT_SWATCH) {
        *item_h = 20.0f;
        *cols = 8;
        *rows = 3;
        *pw = 8.0f * 22.0f + 2.0f;
        *ph = 3.0f * 20.0f + 2.0f;
        *px = hit->x + hit->w - *pw;
        *py = hit->y + hit->h + 2.0f;
        if (*py + *ph > MENU_DH - 8.0f) *py = hit->y - *ph - 2.0f;
        if (*py < 8.0f) *py = 8.0f;
        if (*px < 8.0f) *px = 8.0f;
        if (*px + *pw > MENU_DW - 8.0f) *px = MENU_DW - 8.0f - *pw;
        return 1;
    }
    return 0;
}

static const unsigned char g_palette[24][3] = {
    { 0x56, 0xA8, 0xFF }, { 0xFF, 0xD6, 0x6E }, { 0xFF, 0xBE, 0x5C }, { 0xC9, 0x9B, 0xFF },
    { 0x69, 0xB2, 0xFF }, { 0xFF, 0xFF, 0xFF }, { 0xCD, 0xCD, 0xCD }, { 0x9D, 0x9D, 0x9D },
    { 0x5A, 0xAA, 0xFF }, { 0x6F, 0xE8, 0x91 }, { 0xDA, 0x99, 0xFF }, { 0xC5, 0xA7, 0xFF },
    { 0xFF, 0x56, 0x56 }, { 0xA3, 0xD4, 0x1F }, { 0x37, 0xB1, 0xDA }, { 0xCC, 0x46, 0xCD },
    { 0xCC, 0xE3, 0x35 }, { 0xFF, 0xB0, 0x20 }, { 0xFF, 0x9E, 0x64 }, { 0x7F, 0xB2, 0xFF },
    { 0x7C, 0xFF, 0x7C }, { 0xEB, 0xEB, 0xEB }, { 0x56, 0xFF, 0xF6 }, { 0x00, 0x00, 0x00 }
};

static void menu_popup_choose(int index, float mx, float my) {
    MENU_HIT* hit = (index >= 0 && index < g_hit_count) ? &g_hits[index] : NULL;
    float px, py, pw, ph, ih;
    int cols, rows;
    if (!hit || !menu_popup_geo(hit, &px, &py, &pw, &ph, &ih, &cols, &rows)) return;
    if (!point_in(mx, my, px, py, pw, ph)) return;
    if (hit->kind == HIT_COMBO && hit->value) {
        const int item = (int)((my - py - 1.0f) / ih);
        if (item >= 0 && item < hit->count) {
            *hit->value = item;
            menu_save_all();
            menu_toast_set(L"Setting changed");
        }
    } else if (hit->kind == HIT_SWATCH) {
        const int col = (int)((mx - px - 1.0f) / 22.0f);
        const int row = (int)((my - py - 1.0f) / ih);
        const int p = row * 8 + col;
        if (col >= 0 && col < 8 && row >= 0 && row < 3 && p >= 0 && p < 24) {
            memcpy(g_cfg.color[hit->index], g_palette[p], 3);
            menu_save_all();
            menu_toast_set(L"Colour updated");
        }
    }
}

/* ---- input --------------------------------------------------------------- */

static void menu_apply_slider(MENU_HIT* h, float mx) {
    float f;
    int v;
    if (!h || h->kind != HIT_SLIDER || !h->value || h->track_w <= 1.0f) return;
    f = (mx - h->track_x) / h->track_w;
    if (f < 0.0f) f = 0.0f;
    if (f > 1.0f) f = 1.0f;
    v = h->lo + (int)(f * (float)(h->hi - h->lo) + 0.5f);
    v = h->lo + ((v - h->lo + h->step / 2) / h->step) * h->step;
    if (v < h->lo) v = h->lo;
    if (v > h->hi) v = h->hi;
    *h->value = v * h->mul;
    cfg_apply();
}

static void menu_toggle_field(MENU_HIT* h) {
    if (!h || !h->value) return;
    *h->value = *h->value ? 0 : 1;
    menu_save_all();
}

static void menu_tick(void) {
    static KEYREP k_menu, k_up, k_down, k_left, k_right, k_esc, k_pgup, k_pgdn,
                 k_home, k_end;
    float sx = 0.0f, sy = 0.0f, mx = 0.0f, my = 0.0f;
    int wheel = rr_gate_take_wheel();
    int have;
    MENU_GEO g;
    int page;

    if (key_edge(g_cfg.menu_key, &k_menu)) {
        if (!g_menu_open) {
            g_menu_clip_saved = GetClipCursor(&g_menu_clip);
            g_menu_open = 1;
            g_menu_drag_hit = -1;
            g_menu_popup = -1;
            g_menu_scroll_drag = 0;
            g_menu_rebind = 0;
            g_menu_lmb = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
            cfg_apply();
            rr_gate_set_open(1);
            ilog("menu: open");
        } else {
            menu_close_panel();
        }
    }
    if (!g_menu_open) return;

    if (rr_gate_foreground()) ClipCursor(NULL);

    if (g_menu_rebind) {
        const DWORD since = GetTickCount() - g_menu_rebind_at;
        int vk;
        for (vk = 1; vk <= 254; ++vk) {
            if (!(GetAsyncKeyState(vk) & 1)) continue;
            if (vk == VK_ESCAPE) {
                g_menu_rebind = 0;
                ilog("menu: rebind cancelled");
                return;
            }
            if (since < 300 && (vk == VK_LBUTTON || vk == VK_RBUTTON ||
                                vk == VK_MBUTTON || vk == VK_XBUTTON1 ||
                                vk == VK_XBUTTON2)) continue;
            if (g_menu_rebind == 1) g_cfg.aim_key = vk;
            else if (g_menu_rebind == 2) g_cfg.trigger_key = vk;
            else if (g_menu_rebind == 3) g_cfg.autoloot_key = vk;
            else if (g_menu_rebind == 5) {
                g_cfg.menu_key = vk;
                /* The poll that bound the key already saw it go down; hold the
                 * repeat timer so the same press does not close the panel. */
                k_menu.held = 1;
                k_menu.next = GetTickCount() + 400;
            } else if (g_menu_rebind == 6) g_cfg.insert_key = vk;
            ilog("menu: bind %s vk=%d",
                 g_menu_rebind == 1 ? "aim" : g_menu_rebind == 2 ? "trigger"
                 : g_menu_rebind == 3 ? "interact"
                 : g_menu_rebind == 5 ? "menu" : "overlay", vk);
            g_menu_rebind = 0;
            menu_save_all();
            menu_toast_set(L"Key bound");
            return;
        }
        return;
    }

    have = menu_cursor(&sx, &sy);
    g = menu_geo(g_vw, g_vh);
    if (have) {
        mx = (sx - g.x) / g.scale;
        my = (sy - g.y) / g.scale;
    }

    page = g_menu_tab < 0 || g_menu_tab > 5 ? 0 : g_menu_tab;

    /* Wheel and keyboard scroll are applied before the page is laid out, so a
     * press and the widget under it use the same frame of reference. While a
     * popup is open the page must not move: the popup remembers a hit index,
     * and scrolling would make that index name a different widget. */
    if (g_menu_popup < 0) {
        if (wheel && g_menu_drag_hit < 0)
            g_menu_scroll[page] -= (float)wheel / 120.0f * 60.0f;
        if (key_rep(VK_UP, &k_up)) g_menu_scroll[page] -= 30.0f;
        if (key_rep(VK_DOWN, &k_down)) g_menu_scroll[page] += 30.0f;
        if (key_rep(VK_HOME, &k_home)) g_menu_scroll[page] = 0.0f;
        if (key_rep(VK_END, &k_end)) g_menu_scroll[page] = 100000.0f;
    }

    g_menu_content_h = menu_page_build(page, g_menu_scroll[page], 0, 1);
    {
        const int maxs = menu_scroll_max(g_menu_content_h);
        if (g_menu_scroll[page] < 0.0f) g_menu_scroll[page] = 0.0f;
        if (g_menu_scroll[page] > (float)maxs) g_menu_scroll[page] = (float)maxs;
        g_menu_content_h = menu_page_build(page, g_menu_scroll[page], 0, 1);
    }

    /* Page switching from the keyboard, matching the rail. */
    if (g_menu_popup < 0) {
        int next = -1;
        if (key_rep(VK_LEFT, &k_left)) next = (page + 5) % 6;
        if (key_rep(VK_RIGHT, &k_right)) next = (page + 1) % 6;
        if (key_rep(VK_PRIOR, &k_pgup)) next = (page + 5) % 6;
        if (key_rep(VK_NEXT, &k_pgdn)) next = (page + 1) % 6;
        if (next >= 0) {
            g_menu_tab = next;
            g_menu_popup = -1;
            g_menu_drag_hit = -1;
            g_menu_scroll_drag = 0;
            menu_save_all();
            ilog("menu: tab=%d", next);
            return;
        }
    }

    if (key_edge(VK_ESCAPE, &k_esc)) {
        if (g_menu_popup >= 0) g_menu_popup = -1;
        else menu_close_panel();
        return;
    }

    {
        const int down = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
        const int edge = down && !g_menu_lmb;
        const MENU_HEADER hb = menu_header_layout();

        /* Popup first: a click inside chooses, a click outside only closes it. */
        if (g_menu_popup >= 0) {
            if (have && edge) {
                menu_popup_choose(g_menu_popup, mx, my);
                g_menu_popup = -1;
                g_menu_lmb = down;
                return;
            }
            if (!down) g_menu_lmb = down;
            return;
        }

        /* Header buttons and the drag handle. */
        if (have && edge && point_in(mx, my, 6.0f, 11.0f, 964.0f, 26.0f) && !g_menu_win_drag) {
            if (point_in(mx, my, hb.close_x, hb.y, 19.0f, 19.0f)) {
                menu_close_panel();
                return;
            }
            if (point_in(mx, my, hb.save_x, hb.y, 42.0f, 19.0f)) {
                cfg_apply();
                cfg_save();
                menu_toast_set(L"Settings saved");
                g_menu_lmb = down;
                return;
            }
            if (point_in(mx, my, hb.load_x, hb.y, 42.0f, 19.0f)) {
                cfg_load();
                cfg_apply();
                menu_toast_set(L"Settings loaded");
                g_menu_lmb = down;
                return;
            }
            g_menu_win_drag = 1;
            g_menu_win_moved = 0;
            g_menu_grab_x = sx - g.x;
            g_menu_grab_y = sy - g.y;
            g_menu_lmb = down;
            return;
        }
        if (g_menu_win_drag) {
            if (have && down) {
                float nx = sx - g_menu_grab_x;
                float ny = sy - g_menu_grab_y;
                const float maxx = (g_vw - g.w - 8.0f > 8.0f) ? g_vw - g.w - 8.0f : 8.0f;
                const float maxy = (g_vh - g.h - 8.0f > 8.0f) ? g_vh - g.h - 8.0f : 8.0f;
                if (nx < 8.0f) nx = 8.0f;
                if (ny < 8.0f) ny = 8.0f;
                if (nx > maxx) nx = maxx;
                if (ny > maxy) ny = maxy;
                if ((int)(nx + 0.5f) != (int)(g.x + 0.5f) ||
                    (int)(ny + 0.5f) != (int)(g.y + 0.5f))
                    g_menu_win_moved = 1;
                g_cfg.menu_x = (int)(nx + 0.5f);
                g_cfg.menu_y = (int)(ny + 0.5f);
            }
            if (!down) {
                if (g_menu_win_moved) menu_save_all();
                g_menu_win_drag = 0;
                g_menu_win_moved = 0;
            }
            g_menu_lmb = down;
            return;
        }

        /* Rail. */
        if (have && edge && point_in(mx, my, MENU_RAIL_X, MENU_BODY_Y, MENU_RAIL_W, 372.0f)) {
            const int tab = (int)((my - MENU_BODY_Y) / 62.0f);
            if (tab >= 0 && tab < 6 && tab != page) {
                g_menu_tab = tab;
                g_menu_popup = -1;
                g_menu_drag_hit = -1;
                menu_save_all();
            }
            g_menu_lmb = down;
            return;
        }

        /* Scrollbar: drag the thumb, or jump to a point on the track. */
        if (have && edge && point_in(mx, my, 961.0f, MENU_VIEW_TOP, 9.0f, MENU_VIEW_H) &&
            g_menu_content_h > MENU_VIEW_H) {
            const float thumb_h = MENU_VIEW_H * MENU_VIEW_H / g_menu_content_h;
            const float maxs = g_menu_content_h - MENU_VIEW_H;
            const float thumb_y = MENU_VIEW_TOP + (g_menu_scroll[page] / maxs) *
                                  (MENU_VIEW_H - thumb_h);
            if (my >= thumb_y && my <= thumb_y + thumb_h) {
                g_menu_scroll_grab = my - thumb_y;
            } else {
                g_menu_scroll_grab = thumb_h * 0.5f;
                g_menu_scroll_drag = 1;
            }
            g_menu_scroll_drag = 1;
            g_menu_lmb = down;
            return;
        }
        if (g_menu_scroll_drag) {
            if (have && down) {
                const float thumb_h = MENU_VIEW_H * MENU_VIEW_H / g_menu_content_h;
                const float maxs = g_menu_content_h - MENU_VIEW_H;
                float f;
                if (maxs <= 0.0f) f = 0.0f;
                else f = (my - g_menu_scroll_grab - MENU_VIEW_TOP) /
                         (MENU_VIEW_H - thumb_h);
                if (f < 0.0f) f = 0.0f;
                if (f > 1.0f) f = 1.0f;
                g_menu_scroll[page] = f * maxs;
            }
            if (!down) g_menu_scroll_drag = 0;
            g_menu_lmb = down;
            return;
        }

        /* Widgets. */
        if (have && edge) {
            int i;
            for (i = g_hit_count - 1; i >= 0; --i) {
                MENU_HIT* hit = &g_hits[i];
                if (!point_in(mx, my, hit->x, hit->y, hit->w, hit->h)) continue;
                switch (hit->kind) {
                case HIT_TOGGLE:
                    menu_toggle_field(hit);
                    break;
                case HIT_SLIDER:
                    g_menu_drag_hit = i;
                    menu_apply_slider(hit, mx);
                    break;
                case HIT_COMBO:
                case HIT_SWATCH:
                    g_menu_popup = i;
                    break;
                case HIT_KEY:
                    g_menu_rebind = hit->rebind;
                    g_menu_rebind_at = GetTickCount();
                    break;
                default:
                    break;
                }
                g_menu_lmb = down;
                return;
            }
        }

        if (have && g_menu_drag_hit >= 0 && down && g_menu_drag_hit < g_hit_count)
            menu_apply_slider(&g_hits[g_menu_drag_hit], mx);
        if (!down && g_menu_drag_hit >= 0) {
            g_menu_drag_hit = -1;
            menu_save_all();
        }
        g_menu_lmb = down;
    }
}

/* ---- painting ------------------------------------------------------------ */

static void menu_tab_icon(int tab, float x, float y, float s, UINT32 argb) {
    const float cx = x + s * 0.5f, cy = y + s * 0.5f;
    switch (tab) {
    case 0: /* players */
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx - s * 0.15f, cy - s * 0.22f),
                                             s * 0.14f, s * 0.14f), g_brush, 1.2f);
        ui_line(cx - s * 0.38f, cy + s * 0.35f, cx - s * 0.38f, cy + s * 0.24f, argb, 1.2f);
        ui_line(cx - s * 0.38f, cy + s * 0.24f, cx - s * 0.30f, cy + s * 0.10f, argb, 1.2f);
        ui_line(cx - s * 0.30f, cy + s * 0.10f, cx, cy + s * 0.10f, argb, 1.2f);
        ui_line(cx, cy + s * 0.10f, cx + s * 0.08f, cy + s * 0.24f, argb, 1.2f);
        ui_line(cx + s * 0.08f, cy + s * 0.24f, cx + s * 0.08f, cy + s * 0.35f, argb, 1.2f);
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx + s * 0.24f, cy - s * 0.12f),
                                             s * 0.10f, s * 0.10f), g_brush, 1.1f);
        ui_line(cx + s * 0.10f, cy + s * 0.26f, cx + s * 0.40f, cy + s * 0.26f, argb, 1.1f);
        break;
    case 1: /* label tag */
        ui_line(cx - s * 0.36f, cy + s * 0.02f, cx - s * 0.36f, cy - s * 0.26f, argb, 1.2f);
        ui_line(cx - s * 0.36f, cy - s * 0.26f, cx - s * 0.04f, cy - s * 0.26f, argb, 1.2f);
        ui_line(cx - s * 0.04f, cy - s * 0.26f, cx + s * 0.36f, cy + s * 0.10f, argb, 1.2f);
        ui_line(cx + s * 0.36f, cy + s * 0.10f, cx - s * 0.06f, cy + s * 0.38f, argb, 1.2f);
        ui_line(cx - s * 0.06f, cy + s * 0.38f, cx - s * 0.36f, cy + s * 0.02f, argb, 1.2f);
        ui_fill(cx - s * 0.20f, cy - s * 0.12f, 2.6f, 2.6f, argb, 1.3f);
        break;
    case 2: /* loot crate */
        ui_line(cx - s * 0.34f, cy - s * 0.08f, cx, cy - s * 0.34f, argb, 1.2f);
        ui_line(cx, cy - s * 0.34f, cx + s * 0.34f, cy - s * 0.08f, argb, 1.2f);
        ui_line(cx + s * 0.34f, cy - s * 0.08f, cx + s * 0.34f, cy + s * 0.28f, argb, 1.2f);
        ui_line(cx + s * 0.34f, cy + s * 0.28f, cx, cy + s * 0.44f, argb, 1.2f);
        ui_line(cx, cy + s * 0.44f, cx - s * 0.34f, cy + s * 0.28f, argb, 1.2f);
        ui_line(cx - s * 0.34f, cy + s * 0.28f, cx - s * 0.34f, cy - s * 0.08f, argb, 1.2f);
        ui_line(cx - s * 0.34f, cy - s * 0.08f, cx, cy + s * 0.14f, 0x80FFFFFFu, 1.0f);
        ui_line(cx, cy + s * 0.14f, cx + s * 0.34f, cy - s * 0.08f, 0x80FFFFFFu, 1.0f);
        ui_line(cx, cy + s * 0.14f, cx, cy + s * 0.44f, 0x80FFFFFFu, 1.0f);
        break;
    case 3: /* aim */
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy),
                                             s * 0.27f, s * 0.27f), g_brush, 1.2f);
        ui_line(cx - s * 0.42f, cy, cx - s * 0.28f, cy, argb, 1.2f);
        ui_line(cx + s * 0.28f, cy, cx + s * 0.42f, cy, argb, 1.2f);
        ui_line(cx, cy - s * 0.42f, cx, cy - s * 0.28f, argb, 1.2f);
        ui_line(cx, cy + s * 0.28f, cx, cy + s * 0.42f, argb, 1.2f);
        break;
    case 4: /* radar */
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy),
                                             s * 0.36f, s * 0.36f), g_brush, 1.2f);
        ui_line(cx, cy, cx + s * 0.24f, cy - s * 0.24f, argb, 1.2f);
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy),
                                             s * 0.13f, s * 0.13f), g_brush, 1.0f);
        break;
    default: /* colours: droplet */
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy + s * 0.12f),
                                             s * 0.22f, s * 0.22f), g_brush, 1.2f);
        ui_line(cx - s * 0.14f, cy + s * 0.02f, cx, cy - s * 0.34f, argb, 1.2f);
        ui_line(cx, cy - s * 0.34f, cx + s * 0.14f, cy + s * 0.02f, argb, 1.2f);
        break;
    }
}

static void menu_draw_popup(float mx, float my, int have) {
    MENU_HIT* hit;
    float px, py, pw, ph, ih;
    int cols, rows, i;
    if (g_menu_popup < 0 || g_menu_popup >= g_hit_count) return;
    hit = &g_hits[g_menu_popup];
    if (!menu_popup_geo(hit, &px, &py, &pw, &ph, &ih, &cols, &rows)) return;

    ui_fill(px + 4.0f, py + 5.0f, pw, ph, 0x50000000u, 0.0f);
    ui_fill(px, py, pw, ph, 0xFF1E1E1Eu, 0.0f);
    ui_stroke(px + 0.5f, py + 0.5f, pw - 1.0f, ph - 1.0f, 0xFF333333u, 1.0f, 0.0f);

    if (hit->kind == HIT_COMBO) {
        for (i = 0; i < hit->count; ++i) {
            const float iy = py + 1.0f + (float)i * ih;
            const int hot = have && point_in(mx, my, px + 1.0f, iy, pw - 2.0f, ih);
            const int sel = (hit->value && *hit->value == i);
            if (hot) ui_fill(px + 1.0f, iy, pw - 2.0f, ih, 0xFF2B2B2Bu, 0.0f);
            ui_text(hit->items[i], px + 7.0f, iy, pw - 14.0f, ih,
                    sel ? UI_ACCENT : (hot ? UI_TEXT : UI_MUTED), g_fmt_combo);
        }
    } else {
        for (i = 0; i < 24; ++i) {
            const float cx = px + 1.0f + (float)(i % 8) * 22.0f;
            const float cy = py + 1.0f + (float)(i / 8) * ih;
            const int hot = have && point_in(mx, my, cx, cy, 22.0f, ih);
            g_brush->SetColor(col(0xFF000000u | ((UINT32)g_palette[i][0] << 16) |
                                  ((UINT32)g_palette[i][1] << 8) | g_palette[i][2], 1.0f));
            g_d2d_ctx->FillRectangle(D2D1::RectF(cx + 3.0f, cy + 3.0f, cx + 19.0f, cy + 17.0f),
                                     g_brush);
            if (hot)
                ui_stroke(cx + 2.5f, cy + 2.5f, 17.0f, 15.0f, UI_ACCENT, 1.0f, 0.0f);
        }
    }
}

static void draw_menu(float W, float H, int seen) {
    MENU_GEO g;
    float mx = 0.0f, my = 0.0f;
    int have;
    int i;
    DWORD now;

    if (!g_d2d_ctx || !g_brush) return;
    if (!g_fmt_ui || !g_fmt_h2 || !g_fmt_note || !g_fmt_big || !g_fmt_small ||
        !g_fmt_small_r || !g_fmt_tab || !g_fmt_tiny || !g_fmt_brand ||
        !g_fmt_pill || !g_fmt_btn || !g_fmt_combo || !g_fmt_bind || !g_fmt_hex)
        return;

    g = menu_geo(W, H);
    have = menu_cursor(&mx, &my);
    if (have) {
        mx = (mx - g.x) / g.scale;
        my = (my - g.y) / g.scale;
    }

    g_d2d_ctx->SetTransform(
        D2D1::Matrix3x2F::Scale(g.scale, g.scale) *
        D2D1::Matrix3x2F::Translation(g.x, g.y));
    g_d2d_ctx->PushAxisAlignedClip(D2D1::RectF(0.0f, 0.0f, MENU_DW, MENU_DH),
                                   D2D1_ANTIALIAS_MODE_ALIASED);

    /* Hard square shadow and the six-ring window bevel. */
    ui_fill(8.0f, 10.0f, MENU_DW, MENU_DH, 0x50000000u, 0.0f);
    ui_fill(0.0f, 0.0f, MENU_DW, MENU_DH, UI_BG, 0.0f);
    {
        static const int ring[6] = { 12, 61, 43, 43, 43, 61 };
        for (i = 0; i < 6; ++i) {
            const UINT32 c = 0xFF000000u | ((UINT32)ring[i] << 16) |
                             ((UINT32)ring[i] << 8) | (UINT32)ring[i];
            ui_stroke((float)i + 0.5f, (float)i + 0.5f,
                      MENU_DW - 2.0f * (float)i - 1.0f,
                      MENU_DH - 2.0f * (float)i - 1.0f, c, 1.0f, 0.0f);
        }
    }

    /* Signature strip: cyan -> magenta -> lime. */
    {
        const float sx = 7.0f, sy = 6.0f, sw = 962.0f;
        const int seg = 96;
        for (i = 0; i < seg; ++i) {
            const float t = (float)i / (float)seg;
            const UINT32 c = (t < 0.5f)
                ? ui_mix(0xFF37B1DAu, 0xFFCC46CDu, t * 2.0f)
                : ui_mix(0xFFCC46CDu, 0xFFCCE335u, (t - 0.5f) * 2.0f);
            ui_fill(sx + sw * (float)i / (float)seg, sy,
                    sw / (float)seg + 1.0f, 4.0f, c, 0.0f);
        }
        ui_line(sx, sy + 4.0f, sx + sw, sy + 4.0f, 0xFF000000u, 1.0f);
        ui_line(sx, sy + 5.0f, sx + sw, sy + 5.0f, 0xFF060606u, 1.0f);
    }

    /* Title bar. */
    {
        const MENU_HEADER hb = menu_header_layout();
        /* The pill reports the game, not the switches: it is the same signal
         * the HTML header has, so an all-features-off session still reads as
         * attached while a body is on screen. */
        const int live_now = seen > 0;
        wchar_t pill[32];
        const int save_hot = have && point_in(mx, my, hb.save_x, hb.y, 42.0f, 19.0f);
        const int load_hot = have && point_in(mx, my, hb.load_x, hb.y, 42.0f, 19.0f);
        const int close_hot = have && point_in(mx, my, hb.close_x, hb.y, 19.0f, 19.0f);

        ui_vgrad(6.0f, 11.0f, 964.0f, 26.0f, 0xFF1B1B1Bu, 0xFF141414u);
        ui_line(6.0f, 37.0f, 970.0f, 37.0f, UI_BLACK, 1.0f);

        /* Brand mark: three slices of the signature gradient. */
        ui_fill(8.0f, 18.0f, 4.0f, 12.0f, 0xFF37B1DAu, 0.0f);
        ui_fill(12.0f, 18.0f, 4.0f, 12.0f, 0xFFCC46CDu, 0.0f);
        ui_fill(16.0f, 18.0f, 4.0f, 12.0f, 0xFFCCE335u, 0.0f);
        ui_stroke(7.5f, 17.5f, 13.0f, 13.0f, UI_BLACK, 1.0f, 0.0f);
        {
            const float bw = ui_text_w(L"FELONIOUS ", g_fmt_brand);
            ui_text(L"FELONIOUS", 27.0f, 15.0f, 120.0f, 18.0f, 0xFF8A8A8Au, g_fmt_brand);
            ui_text(L"FUNNERY", 27.0f + bw, 15.0f, 120.0f, 18.0f, UI_ACCENT, g_fmt_brand);
        }

        /* Status pill. */
        if (live_now)
            _snwprintf_s(pill, 32, _TRUNCATE, L"%d player%s", seen,
                         seen == 1 ? L"" : L"s");
        else
            wcscpy_s(pill, 32, L"No game");
        ui_fill(hb.pill_x, hb.y, hb.pill_w, 17.0f, 0xFF101010u, 0.0f);
        ui_stroke(hb.pill_x + 0.5f, hb.y + 0.5f, hb.pill_w - 1.0f, 16.0f,
                  live_now ? 0xFF33440Au : UI_LINE, 1.0f, 0.0f);
        g_brush->SetColor(col(live_now ? UI_ACCENT : 0xFF444444u, 1.0f));
        g_d2d_ctx->FillEllipse(
            D2D1::Ellipse(D2D1::Point2F(hb.pill_x + 8.0f, hb.y + 8.5f), 2.5f, 2.5f), g_brush);
        ui_text(pill, hb.pill_x + 14.0f, hb.y,
                hb.pill_w - 18.0f, 17.0f, live_now ? UI_TEXT : 0xFF7A7A7Au, g_fmt_pill);

        /* Save / Load / close. */
        ui_vgrad(hb.save_x, hb.y, 42.0f, 19.0f,
                 save_hot ? 0xFF2C2C2Cu : 0xFF242424u,
                 save_hot ? 0xFF222222u : 0xFF1C1C1Cu);
        ui_stroke(hb.save_x + 0.5f, hb.y + 0.5f, 41.0f, 18.0f, UI_BLACK, 1.0f, 0.0f);
        ui_text(L"Save", hb.save_x, hb.y, 42.0f, 19.0f,
                save_hot ? 0xFFE6E6E6u : 0xFFB5B5B5u, g_fmt_btn);

        ui_vgrad(hb.load_x, hb.y, 42.0f, 19.0f,
                 load_hot ? 0xFF2C2C2Cu : 0xFF242424u,
                 load_hot ? 0xFF222222u : 0xFF1C1C1Cu);
        ui_stroke(hb.load_x + 0.5f, hb.y + 0.5f, 41.0f, 18.0f, UI_BLACK, 1.0f, 0.0f);
        ui_text(L"Load", hb.load_x, hb.y, 42.0f, 19.0f,
                load_hot ? 0xFFE6E6E6u : 0xFFB5B5B5u, g_fmt_btn);

        ui_vgrad(hb.close_x, hb.y, 19.0f, 19.0f,
                 close_hot ? 0xFF2C2C2Cu : 0xFF242424u,
                 close_hot ? 0xFF222222u : 0xFF1C1C1Cu);
        ui_stroke(hb.close_x + 0.5f, hb.y + 0.5f, 18.0f, 18.0f, UI_BLACK, 1.0f, 0.0f);
        ui_line(hb.close_x + 6.0f, hb.y + 6.0f, hb.close_x + 13.0f, hb.y + 13.0f,
                close_hot ? 0xFFFFFFFFu : 0xFF9D9D9Du, 1.4f);
        ui_line(hb.close_x + 13.0f, hb.y + 6.0f, hb.close_x + 6.0f, hb.y + 13.0f,
                close_hot ? 0xFFFFFFFFu : 0xFF9D9D9Du, 1.4f);
    }

    /* Rail. */
    {
        ui_fill(MENU_RAIL_X, MENU_BODY_Y, MENU_RAIL_W, MENU_BODY_BOT - MENU_BODY_Y,
                UI_SIDEBAR, 0.0f);
        ui_line(90.0f, MENU_BODY_Y, 90.0f, MENU_BODY_BOT, UI_LINE, 1.0f);
        ui_line(91.0f, MENU_BODY_Y, 91.0f, MENU_BODY_BOT, 0xFF000000u, 1.0f);

        for (i = 0; i < 6; ++i) {
            const float ty = MENU_BODY_Y + (float)i * 62.0f;
            const int active = (i == g_menu_tab);
            const int hot = have && point_in(mx, my, MENU_RAIL_X, ty, MENU_RAIL_W, 62.0f) &&
                            !active;
            const UINT32 ic = active ? UI_TEXT : (hot ? 0xFF8C8C8Cu : UI_DIM);
            if (active) {
                ui_fill(MENU_RAIL_X, ty, MENU_RAIL_W, 62.0f, UI_BG, 0.0f);
                ui_line(MENU_RAIL_X, ty, MENU_RAIL_X + MENU_RAIL_W, ty, UI_LINE, 1.0f);
                ui_line(MENU_RAIL_X, ty + 61.0f, MENU_RAIL_X + MENU_RAIL_W, ty + 61.0f,
                        0xFF000000u, 1.0f);
                ui_line(MENU_RAIL_X, ty, MENU_RAIL_X, ty + 62.0f, UI_LINE, 1.0f);
                ui_line(MENU_RAIL_X + MENU_RAIL_W - 1.0f, ty,
                        MENU_RAIL_X + MENU_RAIL_W - 1.0f, ty + 62.0f, 0xFF000000u, 1.0f);
            } else {
                if (hot)
                    ui_fill(MENU_RAIL_X + 1.0f, ty + 1.0f, MENU_RAIL_W - 2.0f, 60.0f,
                            0xFF101010u, 0.0f);
                ui_line(MENU_RAIL_X, ty + 61.0f, MENU_RAIL_X + MENU_RAIL_W, ty + 61.0f,
                        UI_LINE, 1.0f);
            }
            menu_tab_icon(i, 31.5f, ty + 11.0f, 21.0f, ic);
            ui_text(g_page_title[i], MENU_RAIL_X, ty + 38.0f, MENU_RAIL_W, 12.0f,
                    active ? 0xFFD2D2D2u : (hot ? 0xFF8C8C8Cu : UI_DIM), g_fmt_tab);
        }
        ui_text(L"RR 30", MENU_RAIL_X, MENU_BODY_BOT - 17.0f, MENU_RAIL_W, 11.0f,
                UI_FAINT, g_fmt_tab);
    }

    /* Measure first: the scrollbar needs the total height and the page build
     * paints immediately, so it cannot be drawn before the clip is in place. */
    g_menu_content_h = menu_page_build(g_menu_tab, g_menu_scroll[g_menu_tab], 0, 0);
    g_d2d_ctx->PushAxisAlignedClip(
        D2D1::RectF(MENU_MAIN_X, MENU_BODY_Y, 970.0f, MENU_BODY_BOT),
        D2D1_ANTIALIAS_MODE_ALIASED);
    menu_page_build(g_menu_tab, g_menu_scroll[g_menu_tab], 1, 1);
    g_d2d_ctx->PopAxisAlignedClip();

    /* Scrollbar. */
    if (g_menu_content_h > MENU_VIEW_H) {
        const float thumb_h = MENU_VIEW_H * MENU_VIEW_H / g_menu_content_h;
        const float maxs = g_menu_content_h - MENU_VIEW_H;
        const float thumb_y = MENU_VIEW_TOP + (g_menu_scroll[g_menu_tab] / maxs) *
                              (MENU_VIEW_H - thumb_h);
        const int hot = have && point_in(mx, my, 961.0f, thumb_y, 9.0f, thumb_h);
        ui_fill(964.0f, thumb_y + 3.0f, 3.0f, thumb_h - 6.0f,
                hot ? 0xFF555555u : 0xFF414141u, 0.0f);
    }

    /* Footer. */
    {
        ui_fill(6.0f, MENU_BODY_BOT, 964.0f, 21.0f, UI_SIDEBAR, 0.0f);
        ui_line(6.0f, MENU_BODY_BOT, 970.0f, MENU_BODY_BOT, UI_LINE, 1.0f);
        g_brush->SetColor(col(seen > 0 ? UI_ACCENT : 0xFF333333u, 1.0f));
        g_d2d_ctx->FillEllipse(
            D2D1::Ellipse(D2D1::Point2F(14.0f, 623.5f), 2.5f, 2.5f), g_brush);
        ui_text(seen > 0 ? L"Attached to ROB RUN" : L"Waiting for game",
                22.0f, 613.0f, 260.0f, 21.0f, UI_DIM, g_fmt_note);
        {
            const wchar_t* keys = L"F1 menu    Insert overlay    Wheel scroll";
            const float kw = ui_text_w(keys, g_fmt_tiny);
            ui_text(keys, 970.0f - 8.0f - kw, 613.0f, kw + 2.0f, 21.0f,
                    UI_DIM, g_fmt_tiny);
        }
    }

    menu_draw_popup(mx, my, have);

    /* Toast. */
    now = GetTickCount();
    if (g_menu_toast[0] && (long)(now - g_menu_toast_at) < 0) {
        const float tw = ui_text_w(g_menu_toast, g_fmt_small);
        const float bw = tw + 22.0f;
        ui_fill(970.0f - bw - 6.0f, MENU_BODY_BOT - 32.0f, bw, 24.0f, 0xFF1C1C1Cu, 0.0f);
        ui_stroke(970.0f - bw - 5.5f, MENU_BODY_BOT - 31.5f, bw - 1.0f, 23.0f,
                  0xFF333333u, 1.0f, 0.0f);
        ui_text(g_menu_toast, 970.0f - bw + 5.0f, MENU_BODY_BOT - 32.0f, bw - 10.0f, 24.0f,
                UI_TEXT, g_fmt_small);
    }

    /* Painted pointer. */
    if (have && mx >= 0.0f && my >= 0.0f && mx <= MENU_DW && my <= MENU_DH) {
        const MENU_HEADER hb = menu_header_layout();
        const int on_btn = point_in(mx, my, hb.save_x, hb.y, 42.0f, 19.0f) ||
                           point_in(mx, my, hb.load_x, hb.y, 42.0f, 19.0f) ||
                           point_in(mx, my, hb.close_x, hb.y, 19.0f, 19.0f);
        if (point_in(mx, my, 6.0f, 11.0f, 964.0f, 26.0f) && !on_btn) {
            const float r = 9.0f;
            ui_line(mx - r, my, mx + r, my, 0x80000000u, 3.0f);
            ui_line(mx, my - r, mx, my + r, 0x80000000u, 3.0f);
            ui_line(mx - r, my, mx + r, my, UI_ACCENT, 1.5f);
            ui_line(mx, my - r, mx, my + r, UI_ACCENT, 1.5f);
        } else {
            ui_line(mx - 10.0f, my + 1.0f, mx - 3.0f, my + 1.0f, 0x80000000u, 2.4f);
            ui_line(mx - 10.0f, my, mx - 3.0f, my, UI_ACCENT, 1.6f);
            ui_line(mx + 3.0f, my, mx + 10.0f, my, UI_ACCENT, 1.6f);
            ui_line(mx, my - 10.0f, mx, my - 3.0f, UI_ACCENT, 1.6f);
            ui_line(mx, my + 3.0f, mx, my + 10.0f, UI_ACCENT, 1.6f);
            ui_fill(mx - 1.5f, my - 1.5f, 3.0f, 3.0f, UI_ACCENT, 1.5f);
        }
    }

    g_d2d_ctx->PopAxisAlignedClip();
    g_d2d_ctx->SetTransform(D2D1::Matrix3x2F::Identity());
}


/* Full rig skeleton. The generated bone table lives in rr_game.c, so the
 * payload asks for one parent index at a time instead of compiling the model
 * header in twice. */
static void draw_skeleton(const RR_PLAYER* p, const RR_CAMERA* cam, int vw, int vh, UINT32 argb) {
    RR_V3 world[RR_MAX_BONES];
    float xy[RR_MAX_BONES * 2];
    const int palette = rr_bone_count();
    int nb = p->nbones;
    int b;

    if (nb < 2) return;
    if (nb > RR_MAX_BONES) nb = RR_MAX_BONES;
    memcpy(world, p->bone, sizeof(RR_V3) * (size_t)nb);
    game_w2s_many(cam, world, nb, vw, vh, xy);
    g_brush->SetColor(col(argb, 0.9f));
    /* The renderer palette is a branch tree; the seven-bone mesh fallback and
     * the animated skeleton model are linear chains. Using the palette parent
     * table for a chain draws the head to the wrong joint, and projecting
     * joints past nbones (they stay zeroed) draws lines from the world origin. */
    if (p->full_rig && nb == palette) {
        for (b = 0; b < nb; ++b) {
            int par = rr_bone_parent(b);
            float x, y, px, py;
            if (par < 0 || par >= nb) continue;
            if (!rr_bone_drawable(b) || !rr_bone_drawable(par)) continue;
            x = xy[b * 2]; y = xy[b * 2 + 1];
            px = xy[par * 2]; py = xy[par * 2 + 1];
            if (!isfinite(x) || !isfinite(y) || !isfinite(px) || !isfinite(py)) continue;
            g_d2d_ctx->DrawLine(D2D1::Point2F(px, py), D2D1::Point2F(x, y), g_brush, 1.1f);
        }
    } else {
        for (b = 0; b + 1 < nb; ++b) {
            const float x = xy[b * 2], y = xy[b * 2 + 1];
            const float px = xy[(b + 1) * 2], py = xy[(b + 1) * 2 + 1];
            if (!isfinite(x) || !isfinite(y) || !isfinite(px) || !isfinite(py)) continue;
            g_d2d_ctx->DrawLine(D2D1::Point2F(px, py), D2D1::Point2F(x, y), g_brush, 1.1f);
        }
    }
}

/* Rarity drives the item and node hues; the fixed kinds keep their own colour
 * so a container never looks like a legendary rifle. Mirrors the external
 * overlay's palette so both builds read the same in a screenshot. */
static UINT32 loot_color(int kind, int rarity) {
    static const UINT32 rarity_colors[] = {
        0xFFE6E6E6, 0xFFE6E6E6, 0xFF91E891, 0xFF69B2FF,
        0xFFD39BFF, 0xFFFFBE5C, 0xFFFF7195
    };
    switch (kind) {
    case 1: case 2:
        if (rarity >= 1 && rarity <= 6) return rarity_colors[rarity];
        return 0xFF69B2FF;
    case 3: return 0xFFFFBE5C;
    case 4: return 0xFFB4C8E1;
    case 5: return 0xFF9CDA72;
    case 6: return 0xFFFF9C66;
    default: return 0xFFEBEBEB;
    }
}

/* A loot kind is drawn only when its own switch is on; the same table gates the
 * radar blips so the dial and the world never disagree. */
static int loot_kind_on(int kind) {
    switch (kind) {
    case 1: return g_cfg.loot;
    case 2: return g_cfg.loot_nodes;
    case 3: return g_cfg.containers;
    case 4: return g_cfg.doors;
    case 5: return g_cfg.dropped;
    case 6: return g_cfg.vehicle_loot;
    default: return 0;
    }
}

/* Unknown rarity shares the "No rarity" bucket, same as the WebView schema. */
static int loot_tier_on(int rarity) {
    if (rarity >= 1 && rarity <= 6) return g_cfg.loot_tiers[rarity];
    return g_cfg.loot_tiers[0];
}

/* Set every frame by the marker pass: a container or a body inside loot range
 * is what the auto-loot key hold reacts to. */
static int g_interact_near = 0;

/* Cached DirectWrite caption, defined with the HUD below. */
static void hud_draw_text(const wchar_t* s, float cx, float y, UINT32 argb);

static void draw_loot_markers(const RR_PLAYER* players, int n, const RR_CAMERA* cam,
                              int vw, int vh) {
    float maxm = g_cfg.max_dist / 100.0f;
    int i;

    g_interact_near = 0;
    for (i = 0; i < n; ++i) {
        const RR_PLAYER* p = &players[i];
        wchar_t wname[RR_NAME_MAX], line[160];
        D2D1_ELLIPSE dot;
        float x, y;
        UINT32 rgb;

        if (!p->valid || !p->is_loot) continue;
        if (p->is_loot == 3 || p->is_loot == 5) {
            if (p->dist <= (float)g_cfg.autoloot_range) g_interact_near = 1;
        }
        if (!loot_kind_on(p->is_loot)) continue;
        if (!loot_tier_on(p->loot_rarity)) continue;
        if (p->dist > maxm) continue;
        if (!game_w2s(cam, &p->pos, vw, vh, &x, &y)) continue;
        if (x < -200.0f || x > vw + 200.0f || y < -100.0f || y > vh + 100.0f) continue;

        rgb = loot_color(p->is_loot, p->loot_rarity);
        g_brush->SetColor(col(rgb, 1.0f));
        dot = D2D1::Ellipse(D2D1::Point2F(x, y), 3.6f, 3.6f);
        g_d2d_ctx->FillEllipse(dot, g_brush);

        /* Dots stay at the full marker range; the label stack uses the same
         * label-range setting (and cached layouts) as the player captions.
         * Hundreds of loot names across a 2 km ESP range used to create a
         * DirectWrite layout per marker per frame, which dominated the frame
         * time in dense scenes. */
        if (!rr_esp_labels_visible(p->dist, g_cfg.esp_text_dist)) continue;
        narrow_to_wide(p->name[0] ? p->name : "loot", wname, RR_NAME_MAX);
        if (g_cfg.prices && (p->is_loot == 1 || p->is_loot == 5 || p->is_loot == 6)) {
            const int npc = p->loot_sell_price > 0 ? p->loot_sell_price : 0;
            const int base = p->loot_base_price > 0 ? p->loot_base_price : 0;
            int price = 0;
            if (g_cfg.price_source == 1) price = base;
            else if (g_cfg.price_source == 2) price = npc + base;
            else price = npc > 0 ? npc : base;
            if (price > 0)
                _snwprintf_s(line, 160, _TRUNCATE, L"%s  %d  %.0fm", wname, price, (double)p->dist);
            else
                _snwprintf_s(line, 160, _TRUNCATE, L"%s  %.0fm", wname, (double)p->dist);
        } else {
            _snwprintf_s(line, 160, _TRUNCATE, L"%s  %.0fm", wname, (double)p->dist);
        }
        hud_draw_text(line, x, y - 16.0f, rgb);
        ++g_prof_loot_labels;
    }
}

/* Top-right dial. Up is the direction the camera looks, so the picture matches
 * what the player sees; the local player sits in the middle and everything past
 * the range is dropped rather than pinned to the rim. */
static void draw_radar(const RR_PLAYER* players, int n, const RR_CAMERA* cam,
                       float W, float H) {
    const RR_PLAYER* local = NULL;
    float cx, cy, R, range, fx, fz, len;
    D2D1_ELLIPSE dial;
    wchar_t label[32];
    int i;

    for (i = 0; i < n; ++i) {
        if (players[i].valid && players[i].local && !players[i].is_loot) { local = &players[i]; break; }
    }
    if (!local || g_cfg.radar_range <= 0) return;

    R = fminf(H * 0.17f, W * 0.13f);
    if (R < 55.0f) return;
    cx = W - R - 26.0f;
    cy = R + 26.0f;
    range = (float)g_cfg.radar_range;

    fx = cam->valid ? cam->fwd.x : 0.0f;
    fz = cam->valid ? cam->fwd.z : 0.0f;
    len = hypotf(fx, fz);
    if (!(len > 0.01f) || !isfinite(len)) { fx = 0.0f; fz = 1.0f; }
    else { fx /= len; fz /= len; }

    g_brush->SetColor(col(0x99000000, 1.0f));
    dial = D2D1::Ellipse(D2D1::Point2F(cx, cy), R, R);
    g_d2d_ctx->FillEllipse(dial, g_brush);
    g_brush->SetColor(col(0xCC39FF88, 1.0f));
    g_d2d_ctx->DrawEllipse(dial, g_brush, 1.6f);
    dial = D2D1::Ellipse(D2D1::Point2F(cx, cy), R * 0.5f, R * 0.5f);
    g_brush->SetColor(col(0x4439FF88, 1.0f));
    g_d2d_ctx->DrawEllipse(dial, g_brush, 1.0f);
    g_d2d_ctx->DrawLine(D2D1::Point2F(cx - R * 0.5f, cy), D2D1::Point2F(cx + R * 0.5f, cy), g_brush, 1.0f);
    g_d2d_ctx->DrawLine(D2D1::Point2F(cx, cy - R * 0.5f), D2D1::Point2F(cx, cy + R * 0.5f), g_brush, 1.0f);

    for (i = 0; i < n; ++i) {
        const RR_PLAYER* p = &players[i];
        float dx, dz, lateral, forward, d, x, y;
        UINT32 rgb;

        if (!p->valid || p == local) continue;
        if (p->is_loot) {
            if (!g_cfg.radar_world || !loot_kind_on(p->is_loot) ||
                !loot_tier_on(p->loot_rarity)) continue;
        } else if (p->is_vehicle) {
            if (!g_cfg.radar_world || !g_cfg.vehicle_markers) continue;
        } else {
            if (!rr_relationship_allowed(p->relationships, g_cfg.show_clan,
                                         g_cfg.show_police, g_cfg.show_party)) continue;
            if (p->is_npc && !g_cfg.show_npcs) continue;
            if (!rr_category_allowed(p->role, g_cfg.show_cops, g_cfg.show_robbers,
                                     g_cfg.show_civilians, g_cfg.show_prisoners,
                                     g_cfg.show_npcs)) continue;
        }
        dx = p->pos.x - local->pos.x;
        dz = p->pos.z - local->pos.z;
        lateral = dx * fz - dz * fx;
        forward = dx * fx + dz * fz;
        d = sqrtf(lateral * lateral + forward * forward);
        if (d > range) continue;
        x = cx + lateral * (R / range);
        y = cy - forward * (R / range);

        if (p->is_loot) rgb = loot_color(p->is_loot, p->loot_rarity);
        else if (p->is_vehicle) rgb = 0xFFFFD66E;
        else rgb = (p->dead || p->health == 0 || p->prone == 1 || p->knocked == 1)
                   ? slot_argb(5) : color_for(p);

        g_brush->SetColor(col(rgb, 1.0f));
        if (!p->is_loot && !p->is_vehicle && (p->dead || p->health == 0)) {
            D2D1_ELLIPSE ring = D2D1::Ellipse(D2D1::Point2F(x, y), 3.0f, 3.0f);
            g_d2d_ctx->DrawEllipse(ring, g_brush, 1.4f);
        } else {
            D2D1_ELLIPSE blip = D2D1::Ellipse(D2D1::Point2F(x, y),
                                             p->is_loot ? 2.4f : 3.2f,
                                             p->is_loot ? 2.4f : 3.2f);
            g_d2d_ctx->FillEllipse(blip, g_brush);
        }
    }

    /* Self marker: a short heading tick pointing at the top of the dial. */
    g_brush->SetColor(col(0xFF39FF88, 1.0f));
    g_d2d_ctx->DrawLine(D2D1::Point2F(cx, cy), D2D1::Point2F(cx, cy - 9.0f), g_brush, 2.0f);

    _snwprintf_s(label, 32, _TRUNCATE, L"%d m", g_cfg.radar_range);
    draw_text(label, cx, cy + R + 4.0f, 90.0f, 0xFF39FF88);
}

/* ---- caption placement --------------------------------------------------- */

/* Captions are queued during the player pass and placed after it. A caption
 * that has no free line is dropped for that frame instead of being pushed
 * across the screen: pushing is what turns a doorway with two players into a
 * text pile, because a displaced caption lands on the next one's box.
 *
 * Three pieces:
 *   - one DirectWrite layout per distinct string, kept with its measured width,
 *     so a name is converted, shaped and measured once and not sixty times a
 *     second;
 *   - an 8 px occupancy grid with conservative rounding, so a candidate rect
 *     never slips between two marks;
 *   - per-caption state keyed by model address: the last valid displacement is
 *     offered first and a caption that lost its line waits a few frames before
 *     it tries again, which is what stops the near-two-bodies jitter. */

#define RR_HUD_LABEL_MAX   96
#define RR_HUD_TEXT_MAX   128
#define RR_HUD_CELL         8.0f
#define RR_HUD_GRID_W     512                    /* 4096 px at 8 px cells */
#define RR_HUD_GRID_H     320                    /* 2560 px at 8 px cells */
#define RR_HUD_TEXT_CACHE 192
#define RR_HUD_TEXT_CAP   320.0f
#define RR_HUD_TEXT_H      18.0f
#define RR_HUD_SLOTS      128
#define RR_HUD_REVEAL       5                    /* frames of free space */

typedef struct {
    uint64_t id;
    float    ax, ay;        /* centred on ax, painted at ay + dy */
    float    w, h;
    float    prio;          /* lower is placed first */
    int      rank;          /* order in the previous frame */
    UINT32   argb;
    wchar_t  text[RR_HUD_TEXT_MAX];
} RR_HUD_LABEL;

typedef struct {
    wchar_t            text[RR_HUD_TEXT_MAX];
    UINT32             hash;
    IDWriteTextLayout* layout;
    float              width;
    unsigned           stamp;
} RR_HUD_TEXT_SLOT;

typedef struct {
    uint64_t id;
    float    dy;            /* displacement that fit last time */
    int      visible;
    int      hidden;        /* frames spent without a line */
    int      rank;
    unsigned seen;
} RR_HUD_SLOT;

static RR_HUD_LABEL     g_hud_labels[RR_HUD_LABEL_MAX];
static int              g_hud_label_count;
static RR_HUD_TEXT_SLOT g_hud_text[RR_HUD_TEXT_CACHE];
static RR_HUD_SLOT      g_hud_slots[RR_HUD_SLOTS];
static unsigned         g_hud_grid[RR_HUD_GRID_H][RR_HUD_GRID_W / 32];
static unsigned         g_hud_stamp;
static unsigned         g_hud_frame;

static UINT32 hud_hash(const wchar_t* s) {
    UINT32 h = 2166136261u;
    while (s && *s) { h ^= (UINT32)(unsigned)*s; h *= 16777619u; ++s; }
    return h;
}

/* Returns the cached layout for this exact string, building it on a miss and
 * evicting the least recently used entry when the table is full. NULL means the
 * caller falls back to the uncached DrawText path. */
static RR_HUD_TEXT_SLOT* hud_text_slot(const wchar_t* s) {
    const UINT32 h = hud_hash(s);
    int i, victim = -1;
    unsigned oldest = ~0u;

    if (!s || !s[0]) return NULL;
    for (i = 0; i < RR_HUD_TEXT_CACHE; ++i) {
        RR_HUD_TEXT_SLOT* e = &g_hud_text[i];
        if (e->layout && e->hash == h && !wcscmp(e->text, s)) {
            e->stamp = ++g_hud_stamp;
            return e;
        }
    }
    for (i = 0; i < RR_HUD_TEXT_CACHE; ++i) {
        RR_HUD_TEXT_SLOT* e = &g_hud_text[i];
        if (!e->layout) { if (victim < 0) victim = i; continue; }
        if (e->stamp < oldest) { oldest = e->stamp; victim = i; }
    }
    if (victim < 0) victim = 0;
    if (!g_dw || !g_fmt) return NULL;
    {
        IDWriteTextLayout* layout = NULL;
        DWRITE_TEXT_METRICS m;
        float width;
        RR_HUD_TEXT_SLOT* e = &g_hud_text[victim];

        if (FAILED(g_dw->CreateTextLayout(s, (UINT32)wcslen(s), g_fmt,
                                          RR_HUD_TEXT_CAP, RR_HUD_TEXT_H + 6.0f,
                                          &layout)) || !layout) return NULL;
        ++g_prof_text_builds;
        width = RR_HUD_TEXT_CAP * 0.5f;
        if (SUCCEEDED(layout->GetMetrics(&m)) && isfinite(m.widthIncludingTrailingWhitespace))
            width = m.widthIncludingTrailingWhitespace;
        if (!(width > 4.0f)) width = 4.0f;
        if (width > RR_HUD_TEXT_CAP) width = RR_HUD_TEXT_CAP;

        if (e->layout) { e->layout->Release(); e->layout = NULL; }
        wcsncpy_s(e->text, RR_HUD_TEXT_MAX, s, _TRUNCATE);
        e->hash = h;
        e->layout = layout;
        e->width = width;
        e->stamp = ++g_hud_stamp;
        return e;
    }
}

/* Cached path for a centred caption. The clip rectangle is the reserved width
 * from the layout, so the pixels drawn and the space reserved agree. */
static void hud_draw_text(const wchar_t* s, float cx, float y, UINT32 argb) {
    RR_HUD_TEXT_SLOT* slot = hud_text_slot(s);
    if (!slot || !g_d2d_ctx || !g_brush) {
        draw_text(s, cx, y, 260.0f, argb);
        return;
    }
    {
        const float left = cx - slot->width * 0.5f;
        D2D1_RECT_F clip;
        clip.left = left;
        clip.top = y;
        clip.right = left + slot->width;
        clip.bottom = y + RR_HUD_TEXT_H;
        g_brush->SetColor(col(argb, 1.0f));
        g_d2d_ctx->PushAxisAlignedClip(clip, D2D1_ANTIALIAS_MODE_ALIASED);
        g_d2d_ctx->DrawTextLayout(D2D1::Point2F(left, y), slot->layout, g_brush);
        g_d2d_ctx->PopAxisAlignedClip();
    }
}

/* Outward-rounded cell span. Rounding out is what keeps two rectangles that
 * are 3 px apart from sharing no cell and therefore never colliding. */
static void hud_cells(float x, float y, float w, float h,
                      int* cx0, int* cy0, int* cx1, int* cy1) {
    int a = (int)floorf(x / RR_HUD_CELL);
    int b = (int)ceilf((x + w) / RR_HUD_CELL);
    int c = (int)floorf(y / RR_HUD_CELL);
    int d = (int)ceilf((y + h) / RR_HUD_CELL);
    if (a < 0) a = 0;
    if (c < 0) c = 0;
    if (b > RR_HUD_GRID_W) b = RR_HUD_GRID_W;
    if (d > RR_HUD_GRID_H) d = RR_HUD_GRID_H;
    *cx0 = a; *cy0 = c; *cx1 = b; *cy1 = d;
}

static int hud_grid_free(float x, float y, float w, float h) {
    int x0, y0, x1, y1, r, c;
    hud_cells(x, y, w, h, &x0, &y0, &x1, &y1);
    for (r = y0; r < y1; ++r)
        for (c = x0; c < x1; ++c)
            if (g_hud_grid[r][c >> 5] & (1u << (c & 31))) return 0;
    return 1;
}

static void hud_grid_mark(float x, float y, float w, float h) {
    int x0, y0, x1, y1, r, c;
    hud_cells(x, y, w, h, &x0, &y0, &x1, &y1);
    for (r = y0; r < y1; ++r)
        for (c = x0; c < x1; ++c)
            g_hud_grid[r][c >> 5] |= 1u << (c & 31);
}

/* Per-caption state. Full table evicts the entry seen longest ago, so a body
 * that walked off screen does not hold a displacement slot forever. */
static RR_HUD_SLOT* hud_slot(uint64_t id) {
    int i, victim = -1;
    unsigned oldest = ~0u;

    for (i = 0; i < RR_HUD_SLOTS; ++i)
        if (g_hud_slots[i].id == id && id) return &g_hud_slots[i];
    for (i = 0; i < RR_HUD_SLOTS; ++i) {
        if (!g_hud_slots[i].id) return &g_hud_slots[i];
        if (g_hud_slots[i].seen < oldest) { oldest = g_hud_slots[i].seen; victim = i; }
    }
    if (victim < 0) return NULL;
    memset(&g_hud_slots[victim], 0, sizeof(g_hud_slots[victim]));
    return &g_hud_slots[victim];
}

/* Queue one caption. prio carries the distance bucket and the kind so a near
 * meta line outranks a far name, and both of one body stay in order. */
static void hud_push(uint64_t id, const wchar_t* text, float ax, float ay,
                     float maxw, float prio, UINT32 argb) {
    RR_HUD_LABEL* l;
    RR_HUD_TEXT_SLOT* slot;
    if (!text || !text[0]) return;
    if (g_hud_label_count >= RR_HUD_LABEL_MAX) return;
    /* A body without a model address still gets its own slot, keyed on the text
     * so two captions can never share one displacement. */
    if (!id) id = 0x8000000000000000ull | hud_hash(text);
    slot = hud_text_slot(text);
    l = &g_hud_labels[g_hud_label_count++];
    l->id = id;
    l->ax = ax;
    l->ay = ay;
    l->w = slot ? slot->width : maxw * 0.5f;
    if (l->w > maxw) l->w = maxw;
    l->h = RR_HUD_TEXT_H;
    l->prio = prio;
    l->rank = 0x7FFF;
    l->argb = argb;
    wcsncpy_s(l->text, RR_HUD_TEXT_MAX, text, _TRUNCATE);
}

static int hud_after(const RR_HUD_LABEL* a, const RR_HUD_LABEL* b) {
    if (a->prio != b->prio) return a->prio > b->prio;
    if (a->rank != b->rank) return a->rank > b->rank;
    return a->id > b->id;
}

static void hud_sort(void) {
    int i, j;
    for (i = 1; i < g_hud_label_count; ++i) {
        const RR_HUD_LABEL key = g_hud_labels[i];
        for (j = i - 1; j >= 0 && hud_after(&g_hud_labels[j], &key); --j)
            g_hud_labels[j + 1] = g_hud_labels[j];
        g_hud_labels[j + 1] = key;
    }
}

/* The dial and the open panel are reserved before any caption: a caption never
 * covers a control the player has to click. */
static void hud_reserve_fixed(const RR_PLAYER* players, int n, float W, float H) {
    int i;
    if (g_menu_open) {
        const MENU_GEO mg = menu_geo(W, H);
        hud_grid_mark(mg.x - 4.0f, mg.y - 4.0f, mg.w + 8.0f, mg.h + 8.0f);
    }
    if (!g_cfg.radar || g_cfg.radar_range <= 0) return;
    for (i = 0; i < n; ++i)
        if (players[i].valid && players[i].local && !players[i].is_loot) break;
    if (i >= n) return;
    {
        const float R = fminf(H * 0.17f, W * 0.13f);
        float cx, cy;
        if (R < 55.0f) return;
        cx = W - R - 26.0f;
        cy = R + 26.0f;
        hud_grid_mark(cx - R - 8.0f, cy - R - 8.0f, 2.0f * R + 16.0f, 2.0f * R + 34.0f);
    }
}

static void hud_place_and_draw(const RR_PLAYER* players, int n, float W, float H) {
    static const float offset[] = { 0.0f, -12.0f, 12.0f, -24.0f, 24.0f,
                                    -36.0f, 36.0f, -48.0f, 48.0f };
    const int n_offset = (int)(sizeof offset / sizeof offset[0]);
    int i, k;

    if (!g_hud_label_count || !g_d2d_ctx || !g_brush) return;

    ++g_hud_frame;
    memset(g_hud_grid, 0, sizeof g_hud_grid);
    hud_reserve_fixed(players, n, W, H);

    for (i = 0; i < g_hud_label_count; ++i) {
        const RR_HUD_SLOT* s = hud_slot(g_hud_labels[i].id);
        if (s) g_hud_labels[i].rank = s->rank;
    }
    hud_sort();

    for (i = 0; i < g_hud_label_count; ++i) {
        const RR_HUD_LABEL* l = &g_hud_labels[i];
        RR_HUD_SLOT* s = hud_slot(l->id);
        int placed = 0;

        if (!s) continue;
        if (!s->id) s->id = l->id;
        s->seen = g_hud_frame;
        s->rank = i;

        if (!s->visible && s->hidden > 0 && s->hidden < RR_HUD_REVEAL) {
            ++s->hidden;
            continue;
        }

        for (k = -1; k < n_offset && !placed; ++k) {
            const float dy = (k < 0) ? s->dy : offset[k];
            float x, y;
            if (k >= 0 && dy == s->dy) continue;
            x = l->ax - l->w * 0.5f;
            y = l->ay + dy;
            if (y < 0.0f || y + l->h > H) continue;
            if (x < 2.0f) x = 2.0f;
            if (x + l->w > W - 2.0f) x = W - 2.0f - l->w;
            if (x < 0.0f || !hud_grid_free(x, y, l->w, l->h)) continue;
            hud_grid_mark(x, y, l->w, l->h);
            s->dy = dy;
            s->visible = 1;
            s->hidden = 0;
            placed = 1;
            hud_draw_text(l->text, x + l->w * 0.5f, y, l->argb);
        }
        if (!placed) {
            s->visible = 0;
            if (s->hidden < RR_HUD_REVEAL) ++s->hidden;
        }
    }
    g_hud_label_count = 0;
}

/* ---- target-filter panel -------------------------------------------------
 * Five independent switches drawn as sliding toggles in their own strip under
 * the main panel. Self-contained: its own geometry, its own hit test, its own
 * mouse edge. Nothing in the row table or the big switches is touched, so the
 * existing keyboard navigation keeps working unchanged.
 *
 * A toggle is a pill with a knob that slides left (off) to right (on). Click
 * anywhere on the pill flips it; the knob animates over ~120 ms so the state
 * change reads as motion rather than a jump. */

typedef struct { float x, y, w, h; } IGN_RECT;

#define IGN_ROWS 5

static float g_ign_anim[IGN_ROWS] = { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f };
static int   g_ign_lmb = 0;
static DWORD g_ign_last = 0;

static const wchar_t* const ign_name[IGN_ROWS] = {
    L"Ignore dead", L"Ignore prone", L"Ignore party", L"Ignore clan",
    L"Ignore civilian"
};

static int ign_value(int k) {
    switch (k) {
    case 0: return g_cfg.ign_dead;
    case 1: return g_cfg.ign_prone;
    case 2: return g_cfg.ign_party;
    case 3: return g_cfg.ign_clan;
    case 4: return g_cfg.ign_civilian;
    default: return 0;
    }
}

static void ign_set(int k, int v) {
    switch (k) {
    case 0: g_cfg.ign_dead  = v; break;
    case 1: g_cfg.ign_prone = v; break;
    case 2: g_cfg.ign_party = v; break;
    case 3: g_cfg.ign_clan  = v; break;
    case 4: g_cfg.ign_civilian = v; break;
    default: break;
    }
}

/* Strip geometry in surface pixels. Sits at the bottom-left, clear of the main
 * panel and of the radar in the top-right. */
static IGN_RECT ign_strip(float W, float H) {
    IGN_RECT r;
    r.w = 300.0f;
    r.h = 34.0f + (float)IGN_ROWS * 24.0f + 8.0f;
    r.x = 24.0f;
    r.y = H - r.h - 24.0f;
    if (r.y < 24.0f) r.y = 24.0f;
    if (r.x + r.w > W - 24.0f) r.x = W - r.w - 24.0f;
    if (r.x < 8.0f) r.x = 8.0f;
    return r;
}

/* Pill rect for row k inside the strip. */
static IGN_RECT ign_pill(IGN_RECT s, int k) {
    IGN_RECT p;
    p.w = 46.0f;
    p.h = 20.0f;
    p.x = s.x + s.w - p.w - 14.0f;
    p.y = s.y + 34.0f + (float)k * 24.0f;
    return p;
}

static int ign_cursor(float* mx, float* my) {
    POINT pt;
    RECT rc;
    if (!g_game_hwnd || !IsWindow(g_game_hwnd)) return 0;
    if (g_vw < 64.0f || g_vh < 64.0f) return 0;
    if (!GetCursorPos(&pt)) return 0;
    if (!GetClientRect(g_game_hwnd, &rc)) return 0;
    if (!ScreenToClient(g_game_hwnd, &pt)) return 0;
    const float cw = (float)(rc.right - rc.left);
    const float ch = (float)(rc.bottom - rc.top);
    if (cw < 1.0f || ch < 1.0f) return 0;
    *mx = (float)pt.x * (g_vw / cw);
    *my = (float)pt.y * (g_vh / ch);
    return 1;
}

static int ign_hit(IGN_RECT r, float x, float y) {
    return x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h;
}

/* Input first, so a click lands on the state the painter will show this frame. */
static void ign_tick(float W, float H) {
    const IGN_RECT s = ign_strip(W, H);
    float mx = 0.0f, my = 0.0f;
    const int have = ign_cursor(&mx, &my);
    const int down = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    const int edge = down && !g_ign_lmb;
    g_ign_lmb = down;

    if (edge && have) {
        for (int k = 0; k < IGN_ROWS; ++k) {
            /* Whole row is the click target, not just the pill: a 46x20 pill is
             * a small thing to hit while the game is running. */
            IGN_RECT row = s;
            row.y = s.y + 30.0f + (float)k * 24.0f;
            row.h = 24.0f;
            if (ign_hit(row, mx, my)) {
                ign_set(k, ign_value(k) ? 0 : 1);
                cfg_apply();
                cfg_save();
                break;
            }
        }
    }

    /* Knob animation, time-based so it looks the same at any frame rate. */
    const DWORD now = GetTickCount();
    float dt = g_ign_last ? (float)(now - g_ign_last) : 16.0f;
    g_ign_last = now;
    if (dt > 100.0f) dt = 100.0f;
    const float step = dt / 120.0f;
    for (int k = 0; k < IGN_ROWS; ++k) {
        const float want = ign_value(k) ? 1.0f : 0.0f;
        if (g_ign_anim[k] < want) {
            g_ign_anim[k] += step;
            if (g_ign_anim[k] > want) g_ign_anim[k] = want;
        } else if (g_ign_anim[k] > want) {
            g_ign_anim[k] -= step;
            if (g_ign_anim[k] < want) g_ign_anim[k] = want;
        }
    }
}

static void ign_draw(float W, float H) {
    if (!g_d2d_ctx || !g_brush) return;
    const IGN_RECT s = ign_strip(W, H);
    float mx = 0.0f, my = 0.0f;
    const int have = ign_cursor(&mx, &my);

    /* Backdrop */
    D2D1_RECT_F bg = D2D1::RectF(s.x, s.y, s.x + s.w, s.y + s.h);
    g_brush->SetColor(col(0xE6101418, 1.0f));
    g_d2d_ctx->FillRectangle(bg, g_brush);
    g_brush->SetColor(col(0xFF2A3138, 1.0f));
    g_d2d_ctx->DrawRectangle(bg, g_brush, 1.0f);

    /* Header */
    if (g_fmt_l) {
        D2D1_RECT_F hr = D2D1::RectF(s.x + 14.0f, s.y + 8.0f,
                                     s.x + s.w - 14.0f, s.y + 28.0f);
        text_in(L"TARGET FILTERS", hr, 0xFF6FE3A8, g_fmt_l);
    }

    for (int k = 0; k < IGN_ROWS; ++k) {
        const IGN_RECT p = ign_pill(s, k);
        const float t = g_ign_anim[k];
        IGN_RECT row = s;
        row.y = s.y + 30.0f + (float)k * 24.0f;
        row.h = 24.0f;
        const int hot = have && ign_hit(row, mx, my);

        /* Hover wash across the whole row */
        if (hot) {
            D2D1_RECT_F hb = D2D1::RectF(s.x + 6.0f, row.y,
                                         s.x + s.w - 6.0f, row.y + row.h);
            g_brush->SetColor(col(0x22FFFFFF, 1.0f));
            g_d2d_ctx->FillRectangle(hb, g_brush);
        }

        /* Label */
        if (g_fmt_l) {
            D2D1_RECT_F lr = D2D1::RectF(s.x + 14.0f, row.y + 1.0f,
                                         p.x - 10.0f, row.y + 21.0f);
            text_in(ign_name[k], lr, hot ? 0xFFFFFFFF : 0xFFC8D0D8, g_fmt_l);
        }

        /* Track: grey when off, green when on, blended by the animation. */
        const float r = (0x33 + (0x39 - 0x33) * t) / 255.0f;
        const float g = (0x3A + (0xD6 - 0x3A) * t) / 255.0f;
        const float b = (0x42 + (0x7F - 0x42) * t) / 255.0f;
        D2D1_COLOR_F tc; tc.r = r; tc.g = g; tc.b = b; tc.a = 1.0f;
        g_brush->SetColor(tc);
        D2D1_ROUNDED_RECT track = D2D1::RoundedRect(
            D2D1::RectF(p.x, p.y, p.x + p.w, p.y + p.h), p.h * 0.5f, p.h * 0.5f);
        g_d2d_ctx->FillRoundedRectangle(track, g_brush);

        /* Knob */
        const float pad = 3.0f;
        const float kd = p.h - pad * 2.0f;
        const float kx = p.x + pad + t * (p.w - kd - pad * 2.0f);
        g_brush->SetColor(col(0xFFF2F6FA, 1.0f));
        g_d2d_ctx->FillEllipse(
            D2D1::Ellipse(D2D1::Point2F(kx + kd * 0.5f, p.y + p.h * 0.5f),
                          kd * 0.5f, kd * 0.5f), g_brush);

        /* State word, right of nothing - sits inside the track's left/right */
        if (g_fmt_r) {
            D2D1_RECT_F sr = D2D1::RectF(p.x - 46.0f, row.y + 2.0f,
                                         p.x - 6.0f, row.y + 20.0f);
            text_in(ign_value(k) ? L"ON" : L"OFF", sr,
                    ign_value(k) ? 0xFF6FE3A8 : 0xFF7A848E, g_fmt_r);
        }
    }
}

static void draw_fov_ring(float W, float H) {
    if (!g_cfg.fov_circle || !g_brush || !g_d2d_ctx) return;
    float radius = (float)g_cfg.aim_fov;
    if (radius > H * 0.5f) radius = H * 0.5f;
    if (radius < 4.0f) return;
    g_brush->SetColor(col((slot_argb(14) & 0x00FFFFFFu) | 0xB4000000u, 1.0f));
    g_d2d_ctx->DrawEllipse(
        D2D1::Ellipse(D2D1::Point2F(W * 0.5f, H * 0.5f), radius, radius),
        g_brush, 1.2f);
}

/* Read-only spread display: the yellow ring is the weapon cone at the current
 * crosshair, the red outer ring adds the movement and airborne penalties. The
 * values are radians; the pixel radius is an estimate because the panel does
 * not read the game's FOV field. */
static void draw_spread(const RR_PLAYER* players, int n, float W, float H) {
    const RR_PLAYER* local = NULL;
    float radius, extra;
    int i;

    if (!g_cfg.show_spread || !g_brush || !g_d2d_ctx) return;
    for (i = 0; i < n; ++i) {
        if (players[i].valid && players[i].local && !players[i].is_loot) {
            local = &players[i];
            break;
        }
    }
    if (!local || !local->spread_addr || !local->has_spread_data) return;

    radius = tanf(local->spread_value) * H * 0.9f;
    if (!isfinite(radius) || radius < 3.0f) radius = 3.0f;
    if (radius > H * 0.45f) radius = H * 0.45f;
    g_brush->SetColor(col(0xB4FFD24A, 1.0f));
    g_d2d_ctx->DrawEllipse(
        D2D1::Ellipse(D2D1::Point2F(W * 0.5f, H * 0.5f), radius, radius),
        g_brush, 1.2f);

    extra = (local->has_fake_spread_data ? local->spread_move : 0.0f);
    if (local->has_fake_spread_data && local->spread_air > extra)
        extra = local->spread_air;
    radius += tanf(extra) * H * 0.9f;
    if (radius > H * 0.48f) radius = H * 0.48f;
    g_brush->SetColor(col(0xB4FF5656, 1.0f));
    g_d2d_ctx->DrawEllipse(
        D2D1::Ellipse(D2D1::Point2F(W * 0.5f, H * 0.5f), radius, radius),
        g_brush, 1.0f);
}

static void draw_frame(IDXGISwapChain* swap) {
    static RR_PLAYER players[RR_MAX_PLAYERS];
    static int why_logged = 0;
    RR_CAMERA cam;
    int n, i, shown = 0;
    float W, H;

    if (InterlockedCompareExchange(&g_draw_on, 1, 1) == 0) {
        if (!why_logged) { why_logged = 1; ilog("draw: bailed, drawing switched off"); }
        return;
    }
    /* Polled before the D2D gate: the menu must answer F1 even on a frame where
     * the device is still being built. */
    menu_tick();
    if (!d2d_init(swap)) {
        if (!why_logged) { why_logged = 1; ilog("draw: bailed, d2d_init failed"); }
        return;
    }
    if (!g_target && !make_target()) {
        if (!why_logged) { why_logged = 1; ilog("draw: bailed, make_target failed"); }
        return;
    }
    if (!g_brush) {
        if (!why_logged) { why_logged = 1; ilog("draw: bailed, no brush"); }
        return;
    }

    {
        D2D1_SIZE_F size = g_d2d_ctx->GetSize();
        W = size.width;
        H = size.height;
    }
    if (W < 64 || H < 64) {
        if (!why_logged) { why_logged = 1; ilog("draw: bailed, size %.0fx%.0f", (double)W, (double)H); }
        return;
    }
    /* Hit testing needs the same surface the panel was painted on, and the
     * window the swapchain presents into is what maps a screen cursor
     * position into that surface. */
    g_vw = W;
    g_vh = H;
    /* The swapchain can be recreated on a resolution or fullscreen change; a
     * stale handle would break cursor mapping, the aim foreground gate and the
     * window filter. Re-read the output window and move the gate with it. */
    {
        DXGI_SWAP_CHAIN_DESC sd;
        if (SUCCEEDED(swap->GetDesc(&sd)) && sd.OutputWindow &&
            (sd.OutputWindow != g_game_hwnd || !IsWindow(g_game_hwnd)))
            g_game_hwnd = sd.OutputWindow;
    }

    if (g_game_hwnd) rr_gate_install(g_game_hwnd);

    {
        unsigned long long t_snap = prof_ticks();
        n = game_snapshot(players, RR_MAX_PLAYERS, &cam);
        unsigned long long snap_elapsed = prof_ticks() - t_snap;
        g_prof_snap_ticks += snap_elapsed;
        ++g_prof_snaps;
        InterlockedExchange(&g_players_seen, n);
        /* Per-frame roster cost, separate from the discovery pump: a scene
         * with many bodies reads more transform and rig data, and a stall
         * here would otherwise be invisible in the pump log. */
        static DWORD last_snap_log;
        DWORD snap_ms = g_qpc_freq
            ? (DWORD)(snap_elapsed * 1000ull / (unsigned long long)g_qpc_freq) : 0;
        if (snap_ms >= 20) {
            DWORD now_snap = GetTickCount();
            if (!last_snap_log || now_snap - last_snap_log >= 2000) {
                last_snap_log = now_snap;
                ilog("snap: %lu ms players=%d", (unsigned long)snap_ms, n);
            }
        }
    }

    /* Camera-source diagnostic. The overlay used to project with the
     * BattleCameraModel pose, which the game updates before Cinemachine renders
     * the frame; the brain state sampled here is the pose and lens that produced
     * the picture. dpos/dang show how far apart the two are, and model_fov is
     * what the old lens path would have used. */
    {
        static DWORD camdiag_at;
        const DWORD camdiag_now = GetTickCount();
        if (!camdiag_at || camdiag_now - camdiag_at >= 2000) {
            camdiag_at = camdiag_now;
            /* Screen-space difference for the nearest body between the brain
             * pose this build projects with and the model pose the old path
             * used. A few pixels at range is the visible "floating" marker;
             * zero means the two sources agree and the offset is elsewhere. */
            float pdx = 0.0f, pdy = 0.0f;
            int pid = 0;
            if (cam.fov_source && cam.model_source) {
                const RR_PLAYER* best = NULL;
                float bestd = 1e30f;
                for (int i = 0; i < n; ++i) {
                    const RR_PLAYER* p = &players[i];
                    if (!p->valid || p->local || p->is_vehicle || p->is_loot) continue;
                    if (!isfinite(p->head.x) || !isfinite(p->head.y) || !isfinite(p->head.z)) continue;
                    if (p->dist > 0.0f && p->dist < bestd) { bestd = p->dist; best = p; }
                }
                if (best) {
                    float ax = 0.0f, ay = 0.0f, bx = 0.0f, by = 0.0f;
                    if (game_w2s(&cam, &best->head, (int)W, (int)H, &ax, &ay)) {
                        RR_CAMERA old = cam;
                        old.pos = cam.model_pos;
                        old.fwd = cam.model_fwd;
                        old.right = cam.model_right;
                        old.up = cam.model_up;
                        old.fov = cam.model_fov;   /* the lens the old path used */
                        old.lens_shift_x = old.lens_shift_y = 0.0f;
                        if (game_w2s(&old, &best->head, (int)W, (int)H, &bx, &by)) {
                            pdx = ax - bx;
                            pdy = ay - by;
                            pid = best->id;
                        }
                    }
                }
            }
            ilog("camdiag: valid=%d pose=%s lens=%s berr=%d fov=%.2f model_fov=%.2f "
                 "shift=%.4f/%.4f dutch=%.2f gate=%d sensor=%dx%d "
                 "dpos=%.3f dang=%.2f pos=%.2f/%.2f/%.2f fwd=%.3f/%.3f/%.3f "
                 "proj=%.1f/%.1f pid=%d",
                 cam.valid, cam.pose_source ? "brain" : "model",
                 cam.fov_source ? "brain" : "fallback", cam.brain_err,
                 (double)cam.fov, (double)cam.model_fov,
                 (double)cam.lens_shift_x, (double)cam.lens_shift_y,
                 (double)cam.dutch, cam.gate_fit, cam.sensor_w, cam.sensor_h,
                 (double)cam.brain_pos_delta, (double)cam.brain_angle_delta,
                 (double)cam.pos.x, (double)cam.pos.y, (double)cam.pos.z,
                 (double)cam.fwd.x, (double)cam.fwd.y, (double)cam.fwd.z,
                 (double)pdx, (double)pdy, pid);
        }
    }

    g_d2d_ctx->BeginDraw();
    g_d2d_ctx->SetTransform(D2D1::Matrix3x2F::Identity());

    /* The mark lands before the camera gate: it is proof that the overlay owns a
     * working D2D target on this swapchain, and it stays visible on menus and
     * loading screens where there is nothing else to draw. */
    {
    }

    /* Aim runs on the frame thread with the snapshot this frame already owns:
     * no second reader, no lock, and the camera and size are the ones the
     * projection used. */
    if ((g_cfg.aim || g_cfg.trigger || g_cfg.silent) &&
        cam.valid && n > 0) {
        /* The shot hook is installed once and stays; arming is a per-frame
         * flag inside rr_aim, so turning silent aim off never leaves a
         * half-patched call behind. */
        if (g_cfg.silent && g_cfg.code_patches) game_silent_hook_install();
        rr_aim_update(players, n, &cam, (int)W, (int)H);
        /* Stance summary, throttled. The ignore-dead and ignore-prone switches
         * depend on replicated state that cannot be exercised offline; this
         * line proves in the field whether the flags are being resolved or
         * whether a bad phase/health read is filtering every body. */
        {
            static DWORD stance_log_at;
            const DWORD stance_now = GetTickCount();
            if (stance_now - stance_log_at >= 3000) {
                stance_log_at = stance_now;
                int bodies = 0, dead = 0, knocked = 0, prone = 0, unknown = 0;
                for (int i = 0; i < n; ++i) {
                    const RR_PLAYER* p = &players[i];
                    if (!p->valid || p->is_vehicle || p->is_loot || p->local) continue;
                    ++bodies;
                    if (p->dead || p->health == 0) ++dead;
                    if (p->knocked) ++knocked;
                    if (p->prone == 1) ++prone;
                    else if (p->prone < 0) ++unknown;
                }
                ilog("stance: bodies=%d dead=%d knocked=%d prone=%d unknown=%d sw_prone=%d sw_dead=%d",
                     bodies, dead, knocked, prone, unknown,
                     g_cfg.ign_prone, g_cfg.ign_dead);
                /* Per-body evidence, bounded. ks is the tri-state classifier
                 * (-1 unknown, 0 not down, 1 down), src is RR_DOWN_SRC_* and
                 * the timers are the raw replicated end values. This is what
                 * separates a real knockout from a car-hit ragdoll in the
                 * field. Bodies the classifier flagged are printed first so a
                 * down body is never pushed out of the window by eight healthy
                 * ones ahead of it in roster order. */
                int shown = 0;
                for (int pass = 0; pass < 2 && shown < 8; ++pass) {
                    for (int i = 0; i < n && shown < 8; ++i) {
                        const RR_PLAYER* p = &players[i];
                        if (!p->valid || p->is_vehicle || p->is_loot || p->local) continue;
                        const int evidence = p->knocked != 0 || p->knocked_src != 0;
                        if (pass == 0 && !evidence) continue;
                        if (pass == 1 && evidence) continue;
                        ++shown;
                        ilog("stance body: id=%d k=%d ks=%d src=0x%X ko=%lld rv=%lld kd=%lld pr=%d hp=%d dead=%d d=%.1f inv=%d",
                             (int)p->id, p->knocked, p->knocked_state, p->knocked_src,
                             (long long)p->ko_end, (long long)p->rv_end, (long long)p->kd_end,
                             p->prone, p->health, p->dead, (double)p->dist, p->inveh);
                    }
                }
            }
        }
        /* Instant-lock diagnostics, throttled: what the loop picked, how far off
         * it was, what it asked SendInput for and what it has learned about this
         * game's sensitivity and axis directions. Six lines a second while the
         * aim key is held is enough to reconstruct a divergence. */
                /* Magnet telemetry, throttled: what it locked, the remaining angle,
         * what it asked SendInput for, and the sensitivity it has measured. */
                /* Magnet telemetry, throttled: the locked joint, the remaining angle,
         * what SendInput was asked for, and the sensitivity measured at runtime.
         * Six lines a second while the aim key is held. */
        static int cam_hook_last = -2;
        const int cam_hook = game_cam_hook_state();
        if (cam_hook != cam_hook_last) {
            cam_hook_last = cam_hook;
            ilog("camera: hook=%d (%s)", cam_hook,
                 cam_hook == 2 ? "camera aim applied" :
                 cam_hook == 1 ? "hook installed, waiting for a target" :
                 cam_hook < 0 ? "image mismatch; mouse aim fallback"
                              : "not attempted yet");
        }
        static int silent_hook_last = -2;
        const int silent_hook = game_silent_hook_state();
        if (g_cfg.silent && silent_hook != silent_hook_last) {
            silent_hook_last = silent_hook;
            ilog("silent: hook=%d (%s)", silent_hook,
                 silent_hook == 2 ? "shot redirect applied" :
                 silent_hook == 1 ? "hook installed, waiting for a shot" :
                 silent_hook < 0 ? "image/call mismatch; shots stay untouched"
                                 : "not attempted yet");
        }
        static unsigned aim_log_at;
        RR_AIM_FRAME af;
        rr_aim_frame_stats(&af);
        const unsigned now_frame = (unsigned)g_frames;
        if (af.picked && (now_frame - aim_log_at) >= 10) {
            aim_log_at = now_frame;
            ilog("aim: id=%d bone=%d cam=%d yaw=%.3f pitch=%.3f sent=%d,%d dpc=%.5f cal=%d n=%d lat=%d fov=%.1f",
                 (int)af.id, af.bone, af.cam,
                 (double)af.yaw, (double)af.pitch,
                 af.sent_x, af.sent_y,
                 (double)af.dpc, af.cal, af.cal_samples, af.latency,
                 (double)af.fov);
        }
        if (g_cfg.silent) {
            RR_SILENT_FRAME sf;
            rr_silent_frame_stats(&sf);
            static unsigned silent_log_at;
            if (sf.armed && (now_frame - silent_log_at) >= 60) {
                silent_log_at = now_frame;
                ilog("silent: armed id=%d head=%d body=%d pct=%d fov=%d key=%d held=%d in_fov=%d "
                     "pred=%u/%u/%u fb=%u snap=%u/%u/%u sfb=%u auto=%u age=%u",
                     (int)sf.id, sf.have_head, sf.have_body, sf.head_pct,
                     g_cfg.aim_fov, g_cfg.aim_key, sf.key_held, sf.in_fov,
                     sf.shots, sf.head_shots, sf.body_shots, sf.fallbacks,
                     sf.input_shots, sf.input_head_shots, sf.input_body_shots,
                     sf.input_fallbacks, sf.auto_shots, sf.age_ms);
            }
        }
        /* A held aim key with no pick is the case that used to be invisible:
         * log the candidate flags so a filter or an unreachable body can be
         * told apart from a missing snapshot. */
        if (!af.picked && g_cfg.aim &&
            (GetAsyncKeyState(g_cfg.aim_key) & 0x8000) != 0) {
            static unsigned miss_log_at;
            if (now_frame - miss_log_at >= 60) {
                miss_log_at = now_frame;
                int shown = 0;
                for (int i = 0; i < n && shown < 8; ++i) {
                    const RR_PLAYER* p = &players[i];
                    if (!p->valid || p->is_vehicle || p->is_loot || p->local) continue;
                    ++shown;
                    ilog("aim miss: id=%d d=%.1f dead=%d hp=%d k=%d ks=%d src=0x%X pr=%d rel=0x%X hid=%d inv=%d role='%s'",
                         (int)p->id, (double)p->dist, p->dead, p->health,
                         p->knocked, p->knocked_state, p->knocked_src, p->prone,
                         p->relationships,
                         p->hidden_in_object, p->inveh, p->role);
                }
                if (!shown) ilog("aim miss: no candidates n=%d", n);
            }
        }
    } else {
        rr_aim_update(NULL, 0, NULL, 0, 0);
    }

    if (!cam.valid) {
        draw_fov_ring(W, H);
        if (g_menu_open) draw_menu(W, H, shown);
        g_d2d_ctx->EndDraw();
        return;
    }

    /* Marker pass first so player boxes read on top of loot dots, and so the
     * interact proximity flag is refreshed on every frame the overlay draws. */
    if (g_cfg.loot || g_cfg.loot_nodes || g_cfg.containers || g_cfg.doors ||
        g_cfg.dropped || g_cfg.vehicle_loot) {
        draw_loot_markers(players, n, &cam, (int)W, (int)H);
    } else {
        g_interact_near = 0;
    }

    /* Player pass. Every body gets a role-coloured box, a health bar with the
     * replicated value clamped to its own scale, an armour bar when the flag is
     * set, a head dot, the UTF-8 nickname and one meta line carrying the role,
     * the weapon and the distance. Skipped: corpses, loot, vehicles, the local
     * body, anything flagged inside a container, and every role the shared
     * category switches have turned off. */
    {
        BR_Config* br = br_get();
        const float maxm = g_cfg.max_dist / 100.0f;
        /* Skip reasons are logged at most every three seconds. A body that
         * enforces never draws a box has exactly one reason: dead/hp0 (a
         * misread corpse), hidden (a wrong hide inference), rel (party or
         * police relationship), role (category switch) or dist (range). The
         * evidence line turns each of those into a field observation. */
        static DWORD esp_diag_at;
        const DWORD esp_now = GetTickCount();
        const int esp_diag = esp_now - esp_diag_at >= 3000;
        int esp_drawn = 0, esp_skipped = 0, esp_diag_lines = 0;
        if (esp_diag) esp_diag_at = esp_now;

        for (i = 0; i < n && g_cfg.esp; ++i) {
            RR_PLAYER* p = &players[i];
            RR_V3 top;
            float hx, hy, fx, fy, boxw, boxh, bx, by;
            UINT32 rgb;
            const char* role_label;
            const char* skip = NULL;

            if (!p->valid || p->is_loot || p->is_vehicle) continue;
            /* The local body is drawn only when "Show own character" is on,
             * exactly like the shared renderer. It is not a skip reason: the
             * switch is the user's choice, not a misread filter. */
            if (p->local && !br->show_self) continue;

            if (p->dead) skip = "dead";
            /* A knocked-out body is alive and is drawn in its own colour, so
             * zero health must only hide a corpse whose IsDead flag has not
             * replicated, not a downed player waiting for a revive. */
            else if (p->health == 0 && !p->knocked) skip = "hp0";
            else if (p->hidden_in_object == 1) skip = "hidden";
            else if (!isfinite(p->dist) || p->dist > maxm) skip = "dist";
            else if (!rr_relationship_allowed(p->relationships, br->show_clan,
                                              br->show_police, br->show_party)) skip = "rel";
            else if (p->is_npc && !br->show_npcs) skip = "npc";
            else if (!rr_category_allowed(p->role, br->show_cops, br->show_robbers,
                                          br->show_civilians, br->show_prisoners,
                                          br->show_npcs)) skip = "role";
            if (skip) {
                if (esp_diag && strcmp(skip, "dist") != 0 && esp_diag_lines < 6) {
                    ++esp_diag_lines;
                    ilog("esp skip: id=%d reason=%s d=%.1f hp=%d dead=%d hid=%d rel=0x%X inv=%d role='%s'",
                         (int)p->id, skip, (double)p->dist, p->health, p->dead,
                         p->hidden_in_object, p->relationships, p->inveh, p->role);
                }
                if (strcmp(skip, "dist") != 0) ++esp_skipped;
                continue;
            }
            ++esp_drawn;
            /* Labels have their own range: boxes and the skeleton can stay on
             * at distance while the text stack is culled. */
            const int text_on =
                rr_esp_labels_visible(p->dist, g_cfg.esp_text_dist);

            /* A seated body is shorter than the standing estimate, and its rig
             * may not have resolved on this frame. Keep the head inside the
             * vehicle instead of floating a 1.75 m box above the roof. */
            top = p->head;
            if (p->inveh && !p->mesh_bones) {
                top = p->pos;
                top.y += 1.45f;
            }
            /* Project both anchors even when one is just outside the NDC
             * window: game_w2s still writes finite screen coordinates, and a
             * body clipped by the screen edge must not blink off entirely. */
            hx = hy = fx = fy = NAN;
            int head_ok = game_w2s(&cam, &top, (int)W, (int)H, &hx, &hy);
            int feet_ok = game_w2s(&cam, &p->pos, (int)W, (int)H, &fx, &fy);
            if (!head_ok && !feet_ok) continue;
            if (!isfinite(hx) || !isfinite(hy) || !isfinite(fx) || !isfinite(fy)) {
                /* Exactly one anchor is on the far side of the camera plane
                 * (the camera is inside the body, or a seated rig's head is
                 * behind it). game_w2s leaves that anchor NaN instead of
                 * writing clipped coordinates, so rebuild it from the visible
                 * one with the perspective scale. Without this the whole box
                 * blinked off for one nearby player. */
                float fl = sqrtf(cam.fwd.x * cam.fwd.x + cam.fwd.y * cam.fwd.y +
                                 cam.fwd.z * cam.fwd.z);
                float depth = fl > 1e-6f
                    ? ((p->pos.x - cam.pos.x) * cam.fwd.x +
                       (p->pos.y - cam.pos.y) * cam.fwd.y +
                       (p->pos.z - cam.pos.z) * cam.fwd.z) / fl
                    : 0.0f;
                float tan_half = tanf(cam.fov * 3.14159265f / 360.0f);
                float ppm = (depth > 0.05f && tan_half > 1e-6f)
                    ? (float)H * 0.5f / (tan_half * depth) : 0.0f;
                float span = ppm * (p->inveh ? 1.45f : 1.75f);
                if (!isfinite(span) || span < 2.0f) span = 2.0f;
                if (isfinite(fx) && isfinite(fy)) {
                    if (!isfinite(hx) || !isfinite(hy)) { hx = fx; hy = fy - span; }
                } else if (isfinite(hx) && isfinite(hy)) {
                    fx = hx; fy = hy + span;
                } else continue;
            }
            boxh = fabsf(fy - hy);
            if (!isfinite(boxh)) continue;
            /* Far players are only a few pixels tall; the old 7 px floor hid
             * them well before the configured range was reached. A 2 px floor
             * keeps a 1.8 m body visible past 600 m at 1080p while the 5 px
             * width floor keeps the marker a readable rectangle. */
            if (boxh < 2.0f) boxh = 2.0f;
            if (p->inveh && boxh > 420.0f) boxh = 420.0f;
            bx = (fx + hx) * 0.5f;
            by = fminf(fy, hy);
            if (bx < -200.0f || bx > W + 200.0f ||
                by < -200.0f || by > H + 200.0f) continue;
            if (p->inveh) {
                /* The body leans inside the cabin; cover the horizontal gap
                 * between the feet and the head as well as the seated height. */
                boxw = boxh * 1.30f + fabsf(hx - fx);
            } else {
                boxw = boxh * 0.42f;
            }
            /* A box wider than a third of the screen means the camera is inside
             * a standing body. The seated box is deliberately wider (it covers
             * the cabin), so it gets a looser guard; otherwise a player right
             * next to the vehicle would be skipped at 720p. */
            if (boxw > W * (p->inveh ? 0.85f : 0.30f)) continue;
            if (boxw < 5.0f) boxw = 5.0f;

            ++shown;
            rgb = (p->prone == 1 || p->knocked == 1) ? slot_argb(5) : color_for(p);
            if (g_cfg.boxes) {
                D2D1_RECT_F r;
                r.left = bx - boxw * 0.5f;
                r.top = by;
                r.right = bx + boxw * 0.5f;
                r.bottom = by + boxh;
                g_brush->SetColor(col(rgb, 1.0f));
                g_d2d_ctx->DrawRectangle(r, g_brush, (float)g_cfg.line_w);
            }
            if (g_cfg.skeleton && p->nbones && rr_esp_labels_visible(p->dist, br->skel_distance))
                draw_skeleton(p, &cam, (int)W, (int)H, rr_skeleton_fade(rgb, p->dist));

            if (g_cfg.health && p->health >= 0) {
                const float frac = rr_health_fraction(p->health);
                D2D1_RECT_F bar;
                bar.left = bx - boxw * 0.5f - 6.0f;
                bar.right = bar.left + 3.5f;
                bar.top = by;
                bar.bottom = by + boxh;
                g_brush->SetColor(col(0x70000000, 1.0f));
                g_d2d_ctx->FillRectangle(bar, g_brush);
                g_brush->SetColor(col(rr_health_color(frac) | 0xFF000000u, 1.0f));
                bar.top = by + boxh * (1.0f - frac);
                g_d2d_ctx->FillRectangle(bar, g_brush);
            }

            /* Armor is its own marker: the bar belongs to health, but the
             * shield stays readable when the health bar is off. */
            if (g_cfg.show_armor && p->armor > 0) {
                D2D1_RECT_F ab;
                ab.left = bx + boxw * 0.5f + 3.0f;
                ab.right = ab.left + 3.0f;
                ab.top = by + 1.0f;
                ab.bottom = by + 11.0f;
                g_brush->SetColor(col(slot_argb(9), 0.9f));
                g_d2d_ctx->FillRectangle(ab, g_brush);
            }

            if (g_cfg.show_head) {
                g_brush->SetColor(col(rgb, 0.9f));
                g_d2d_ctx->FillEllipse(D2D1::Ellipse(D2D1::Point2F(hx, hy), 2.4f, 2.4f), g_brush);
            }

            if (text_on && g_cfg.names && p->name[0]) {
                wchar_t wname[RR_NAME_MAX];
                narrow_to_wide(p->name, wname, RR_NAME_MAX);
                if (wname[0])
                    hud_push((p->addr << 1), wname, hx, hy - 15.0f, 260.0f,
                             floorf(p->dist) * 2.0f, slot_argb(6));
            }

            role_label = g_cfg.esp_role_label ? rr_esp_role_label(p->role) : NULL;
            if (text_on && (g_cfg.distance || role_label ||
                            (g_cfg.show_weapon && p->weapon[0]) ||
                            (g_cfg.show_crouch && p->crouch == 1))) {
                wchar_t meta[192], wrole[24], wweap[64];
                const wchar_t* gap;
                UINT32 meta_rgb;
                wrole[0] = wweap[0] = 0;
                if (role_label) narrow_to_wide(role_label, wrole, 24);
                if (g_cfg.show_weapon && p->weapon[0]) {
                    char wbuf[96];
                    rr_format_weapon_label(p->weapon, g_cfg.esp_weapon_mk, wbuf, sizeof wbuf);
                    narrow_to_wide(wbuf, wweap, 64);
                }
                if (g_cfg.show_crouch && p->crouch == 1)
                    wcscpy_s(wrole, 24, L"CROUCH");
                gap = (wrole[0] && wweap[0]) ? L"  " : L"";
                if (g_cfg.distance && (wrole[0] || wweap[0]))
                    _snwprintf_s(meta, 192, _TRUNCATE, L"%s%s%s  %.0fm",
                                 wrole, gap, wweap, (double)p->dist);
                else if (g_cfg.distance)
                    _snwprintf_s(meta, 192, _TRUNCATE, L"%.0fm", (double)p->dist);
                else
                    _snwprintf_s(meta, 192, _TRUNCATE, L"%s%s%s", wrole, gap, wweap);
                meta_rgb = (wrole[0] || wweap[0]) ? slot_argb(7) : slot_argb(8);
                if (meta[0])
                    hud_push((p->addr << 1) | 1u, meta, bx, by + boxh + 2.0f, 300.0f,
                             floorf(p->dist) * 2.0f + 1.0f, meta_rgb);
            }
        }
        if (g_cfg.esp && esp_diag)
            ilog("esp: n=%d drawn=%d skipped=%d range=%.0fm sw_cops=%d sw_robbers=%d sw_civ=%d sw_prison=%d sw_npcs=%d sw_rel=0x%X",
                 n, esp_drawn, esp_skipped, (double)maxm, br->show_cops, br->show_robbers,
                 br->show_civilians, br->show_prisoners, br->show_npcs,
                 (br->show_clan ? RR_REL_CLAN : 0) | (br->show_police ? RR_REL_POLICE : 0) |
                 (br->show_party ? RR_REL_PARTY : 0));
    }

    hud_place_and_draw(players, n, W, H);

    /* Aim-assist capture ring. aim_fov is the pixel radius the picker uses, so
     * the ring shows exactly the zone the aim can acquire from. It belongs to
     * the visuals tab and stays visible whether aim is currently enabled. */
    draw_fov_ring(W, H);
    draw_spread(players, n, W, H);

    if (g_cfg.radar) draw_radar(players, n, &cam, W, H);

    if (g_menu_open) draw_menu(W, H, shown);

    g_d2d_ctx->EndDraw();
}

/* ---- hooks --------------------------------------------------------------- */

/* Per-frame upkeep, defined with the attach path below. */
static void maint_tick(void);

static void on_present(IDXGISwapChain* swap) {
    /* Collision snapshots are captured on this thread: a thread created inside
     * the protected game is killed before it runs. The pump keeps its own
     * 200/500/3000 ms capture cadence, so 40 ms here only refreshes the source
     * pointer and publishes the readiness state. */
    {
        static DWORD last_los;
        DWORD now = GetTickCount();
        if (!last_los || now - last_los >= 40) {
            last_los = now;
            unsigned long long t_los = prof_ticks();
            __try {
                rr_los_pump();
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                static DWORD last_log;
                if (!last_log || GetTickCount() - last_log >= 5000) {
                    last_log = GetTickCount();
                    ilog("los: exception 0x%08lX", GetExceptionCode());
                }
            }
            g_prof_los_ticks += prof_ticks() - t_los;
            ++g_prof_los_calls;
        }
    }
    __try {
        g_swap = swap;
        unsigned long long t_draw = prof_ticks();
        draw_frame(swap);
        g_prof_draw_ticks += prof_ticks() - t_draw;
        ++g_prof_frames;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ilog("draw: exception 0x%08lX, overlay disabled", GetExceptionCode());
        InterlockedExchange(&g_draw_on, 0);
        if (g_menu_open) menu_close_panel();
    }
    /* Counted here, not in draw_frame: the heartbeat must show that Present is
     * firing even when the overlay bails for a target it cannot draw on. */
    InterlockedIncrement(&g_frames);
    maint_tick();

}

/* Unity's D3D11 backend creates a flip-model swapchain (DXGI_SWAP_EFFECT_FLIP_*),
 * which it presents through IDXGISwapChain1::Present1, not the base Present. Both
 * slots point into dxgi and both are patched; whichever one the game calls lands
 * in the same draw path. */
static HRESULT STDMETHODCALLTYPE present_hook(IDXGISwapChain* swap, UINT sync, UINT flags) {
    on_present(swap);
    return g_present_orig(swap, sync, flags);
}

static HRESULT STDMETHODCALLTYPE present1_hook(IDXGISwapChain* swap, UINT sync, UINT flags,
                                               const DXGI_PRESENT_PARAMETERS* params) {
    on_present(swap);
    return g_present1_orig(swap, sync, flags, params);
}

static HRESULT STDMETHODCALLTYPE resize_hook(IDXGISwapChain* swap, UINT count, UINT w,
                                             UINT h, DXGI_FORMAT fmt, UINT flags) {
    drop_target();
    {
        HRESULT hr = g_resize_orig(swap, count, w, h, fmt, flags);
        make_target();
        return hr;
    }
}

static int in_module(const void* p, HMODULE mod) {
    const unsigned char* b;
    const IMAGE_DOS_HEADER* dos;
    const IMAGE_NT_HEADERS* nt;

    if (!mod || !p) return 0;
    b = (const unsigned char*)mod;
    dos = (const IMAGE_DOS_HEADER*)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS*)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return (const unsigned char*)p >= b && (const unsigned char*)p < b + nt->OptionalHeader.SizeOfImage;
}

/* A stub is jmp qword ptr [rip+0] <target>: 14 bytes, position independent, no
 * register touched. The cave is a run of int3 padding between functions in
 * dxgi's executable section - compiler alignment filler that no caller reaches. */
static unsigned char* dxgi_code_cave(size_t need) {
    HMODULE mod = GetModuleHandleW(L"dxgi.dll");
    const unsigned char* b;
    const IMAGE_DOS_HEADER* dos;
    const IMAGE_NT_HEADERS* nt;
    const IMAGE_SECTION_HEADER* s;
    unsigned i;
    int pass;

    if (!mod) return NULL;
    b = (const unsigned char*)mod;
    dos = (const IMAGE_DOS_HEADER*)b;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    nt = (const IMAGE_NT_HEADERS*)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    /* .text is the section every legitimate Present pointer lives in; the CFG
     * thunk page is executable too but is referenced by the loader, so it is
     * only a fallback. */
    for (pass = 0; pass < 2; ++pass) {
        s = IMAGE_FIRST_SECTION(nt);
        for (i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++s) {
            unsigned char* p;
            size_t off;

            if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            if (s->Misc.VirtualSize < need) continue;
            if (pass == 0 && memcmp(s->Name, ".text", 5) != 0) continue;
            p = (unsigned char*)b + s->VirtualAddress;
            for (off = 0; off + need <= s->Misc.VirtualSize; off += 16) {
                size_t k = 0;
                while (k < need && p[off + k] == 0xCC) ++k;
                if (k == need) return p + off;
            }
        }
    }
    return NULL;
}

static void* make_stub(unsigned char* cave, void* target) {
    unsigned char stub[14] = {0xFF, 0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    DWORD old = 0, tmp = 0;

    if (!cave || !target) return NULL;
    memcpy(stub + 6, &target, sizeof target);
    if (!VirtualProtect(cave, sizeof stub, PAGE_EXECUTE_READWRITE, &old)) return NULL;
    memcpy(cave, stub, sizeof stub);
    FlushInstructionCache(GetCurrentProcess(), cave, sizeof stub);
    VirtualProtect(cave, sizeof stub, old, &tmp);
    return cave;
}

/* Unity caches the swapchain's method pointers when it creates the device, so a
 * straight vtable swap can miss every frame. Walk the process once and redirect
 * every aligned pointer that still equals the real Present/Present1 into the
 * hooks. Our own image is skipped so the pass-through pointers stay original.
 *
 * The scan reads through ReadProcessMemory, never through a dereference. Regions
 * are decommitted under a live game: one that vanishes between the VirtualQuery
 * and the scan faults, and a fault raised inside a hand-mapped image used to
 * dispatch nowhere at all (rr_mmap.c), which cost the whole game process. RPM
 * reports the same event as a short read, and nothing on this path can fault. */
#define SWEEP_CHUNK (256u * 1024u)

static int sweep_present_refs(int verbose) {
    static unsigned char* g_sweep_buf;
    const unsigned char* self = (const unsigned char*)g_hinst;
    const unsigned char* self_end = self + (size_t)g_self_span;
    unsigned char* cursor = NULL;
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t want[2];
    void* repl[2];
    int patched = 0;

    want[0] = (uint64_t)(uintptr_t)g_present_orig;
    want[1] = (uint64_t)(uintptr_t)g_present1_orig;
    /* Redirect into dxgi's own cave, never into this image: whatever table the
     * game caches the method in, the value it holds stays inside dxgi. */
    repl[0] = g_present_stub ? g_present_stub : (void*)present_hook;
    repl[1] = g_present1_stub ? g_present1_stub : (void*)present1_hook;

    /* The pass rewrites every word equal to the real Present pointer, and the
     * payload's own globals hold exactly those values. Without the span the
     * sweep cannot tell its own .data from the game's, so it must not run: a
     * miss there turns the pass-through pointer into the hook and recurses. */
    if (!g_self_span) {
        ilog("sweep: own image span unknown, skipped");
        return 0;
    }

    if (!g_sweep_buf)
        g_sweep_buf = (unsigned char*)VirtualAlloc(NULL, SWEEP_CHUNK,
                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_sweep_buf) {
        ilog("sweep: scan buffer refused (%lu)", GetLastError());
        return 0;
    }

    while (VirtualQuery(cursor, &mbi, sizeof mbi) == sizeof mbi) {
        unsigned char* base = (unsigned char*)mbi.BaseAddress;
        unsigned char* next = base + mbi.RegionSize;
        size_t off;

        if (next <= base) break;
        if (mbi.State == MEM_COMMIT &&
            (mbi.Type == MEM_IMAGE || mbi.Type == MEM_PRIVATE) &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY)) &&
            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
            !(self && (g_self_span ? (base < self_end && next > self)
                                   : (base <= self && self < next)))) {
            for (off = 0; off + sizeof(uint64_t) <= mbi.RegionSize; off += SWEEP_CHUNK) {
                size_t chunk = mbi.RegionSize - off;
                size_t got = 0;
                size_t i, n;

                if (chunk > SWEEP_CHUNK) chunk = SWEEP_CHUNK;
                if (!ReadProcessMemory(GetCurrentProcess(), base + off, g_sweep_buf, chunk,
                                       &got) &&
                    !got) {
                    if (!off) ilog("sweep: region %p unreadable, skipped", (void*)base);
                    break;
                }
                n = got / sizeof(uint64_t);
                for (i = 0; i < n; ++i) {
                    uint64_t cand = ((const uint64_t*)g_sweep_buf)[i];
                    uint64_t* q;
                    int k;

                    if (!cand) continue;
                    q = (uint64_t*)(base + off + i * sizeof(uint64_t));
                    for (k = 0; k < 2; ++k) {
                        DWORD oldp = 0;
                        size_t wrote = 0;
                        uint64_t val;

                        if (!want[k] || cand != want[k]) continue;
                        if (!VirtualProtect(q, sizeof(uint64_t), PAGE_READWRITE, &oldp)) continue;
                        val = (uint64_t)(uintptr_t)repl[k];
                        if (WriteProcessMemory(GetCurrentProcess(), q, &val, sizeof val, &wrote) &&
                            wrote == sizeof val)
                            ++patched;
                        VirtualProtect(q, sizeof(uint64_t), oldp, &oldp);
                    }
                }
                if (got < chunk) break;
            }
        }
        cursor = next;
    }
    if (verbose) ilog("sweep: %d Present/Present1 pointers redirected", patched);
    return patched;
}

static int hook_install(void) {
    WNDCLASSEXW wc;
    HWND hwnd;
    DXGI_SWAP_CHAIN_DESC sd;
    IDXGISwapChain* swap = NULL;
    ID3D11Device* dev = NULL;
    D3D_FEATURE_LEVEL fl;
    HRESULT hr;
    DWORD oldp = 0;

    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"PresentSink";
    RegisterClassExW(&wc);
    hwnd = CreateWindowExW(0, L"PresentSink", L"PresentSink", WS_POPUP,
                           0, 0, 8, 8, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) { ilog("hook: sink window failed (%lu)", GetLastError()); return 0; }

    memset(&sd, 0, sizeof sd);
    sd.BufferDesc.Width = 8;
    sd.BufferDesc.Height = 8;
    sd.BufferDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 1;
    sd.OutputWindow = hwnd;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    hr = D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0,
                                       D3D11_SDK_VERSION, &sd, &swap, &dev, &fl, NULL);
    if (FAILED(hr) || !swap) {
        ilog("hook: dummy swapchain failed hr=0x%08lX", (unsigned)hr);
        DestroyWindow(hwnd);
        return 0;
    }

    g_vt = *(void***)swap;
    g_present_orig = (PresentFn)g_vt[8];
    g_present1_orig = (Present1Fn)g_vt[22];
    g_resize_orig = (ResizeFn)g_vt[13];
    {
        HMODULE dxgi = GetModuleHandleW(L"dxgi.dll");
        int has_present1 = in_module((const void*)g_present1_orig, dxgi);
        unsigned char* cave = dxgi_code_cave(14 * 3);
        void* p_present;
        void* p_present1;
        void* p_resize;

        if (cave) {
            g_present_stub = make_stub(cave, (void*)present_hook);
            if (has_present1) g_present1_stub = make_stub(cave + 14, (void*)present1_hook);
            g_resize_stub = make_stub(cave + 28, (void*)resize_hook);
            ilog("hook: cave %p stubs %p/%p/%p", (void*)cave, g_present_stub,
                 g_present1_stub, g_resize_stub);
        } else {
            ilog("hook: no dxgi cave, hooks stay in this image");
        }
        p_present  = g_present_stub ? g_present_stub : (void*)present_hook;
        p_present1 = g_present1_stub ? g_present1_stub : (void*)present1_hook;
        p_resize   = g_resize_stub ? g_resize_stub : (void*)resize_hook;

        if (VirtualProtect(g_vt, 0x200, PAGE_EXECUTE_READWRITE, &oldp)) {
            g_vt[8] = p_present;
            g_vt[13] = p_resize;
            if (has_present1) g_vt[22] = p_present1;
            VirtualProtect(g_vt, 0x200, oldp, &oldp);
        } else {
            ilog("hook: VirtualProtect on the swapchain vtable failed (%lu)", GetLastError());
            swap->Release();
            dev->Release();
            DestroyWindow(hwnd);
            return 0;
        }
        ilog("hook: Present %p => %p, Present1 %p => %p%s (vtable %p)",
             (void*)g_present_orig, p_present, (void*)g_present1_orig,
             p_present1, has_present1 ? "" : " [skipped: not in dxgi]", (void*)g_vt);
    }

    swap->Release();
    dev->Release();
    DestroyWindow(hwnd);
    return 1;
}

/* ---- worker -------------------------------------------------------------- */

/* A thread the loader did not create gets no DLL_THREAD_ATTACH, so the CRT has
 * no per-thread data for it and the first stdio call faults. The CRT exposes the
 * two halves of that notification directly; calling them is what the loader's
 * thread attach would have done, without the extra entry-point work. */
static void raw_mark(const char* what);

extern "C" int __vcrt_thread_attach(void);
extern "C" int __acrt_thread_attach(void);

static void crt_thread_attach(HINSTANCE mod) {
    (void)mod;
    raw_mark("crt: vcrt ->");
    __vcrt_thread_attach();
    raw_mark("crt: vcrt ok");
    __acrt_thread_attach();
    raw_mark("crt: ucrt ok");
}

/* Progress markers that do not touch the CRT, for the window where the CRT has
 * no per-thread data yet: a missing marker then means the line above it never
 * ran, and the line above it cannot be the logger's fault. */
static void raw_mark(const char* what) {
    char path[512];
    HANDLE h;
    DWORD wrote = 0;
    size_t n = strlen(what);
    artifact_path("rr_int.raw", path, sizeof path);
    h = CreateFileA(path, FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, what, (DWORD)n, &wrote, NULL);
    WriteFile(h, "\r\n", 2, &wrote, NULL);
    CloseHandle(h);
}

/* The CRT answers a bad argument with __fastfail, which leaves nothing behind:
 * no exception, no log, just a dead process. The handler runs first, so it turns
 * that silence into a line naming the failing call. */
static void invalid_parameter_handler(const wchar_t* expr, const wchar_t* fn,
                                      const wchar_t* file, unsigned line,
                                      uintptr_t reserved) {
    char msg[1024];
    char e[192] = "", f[192] = "", fl[192] = "";
    (void)reserved;
    if (expr) WideCharToMultiByte(CP_ACP, 0, expr, -1, e, sizeof e, NULL, NULL);
    if (fn)   WideCharToMultiByte(CP_ACP, 0, fn, -1, f, sizeof f, NULL, NULL);
    if (file) WideCharToMultiByte(CP_ACP, 0, file, -1, fl, sizeof fl, NULL, NULL);
    _snprintf_s(msg, sizeof msg, _TRUNCATE,
                "!!! invalid parameter: expr='%s' fn='%s' at %s:%u", e, f, fl, line);
    raw_mark(msg);
}

/* Everything the payload needs at attach time, on the thread the mapper called
 * DllMain from. The anti-cheat terminates the process the moment a thread starts
 * inside the protected game - a DLL that only calls CreateThread is killed with
 * the new thread still unstarted, while the same DLL run inline survives - so
 * this image owns no thread. The per-frame work runs from the Present hook, on
 * the game's own render thread, which costs nothing extra: draw_frame already
 * runs there and the snapshot it draws is the state the loop used to poll. */
static int   g_hooked = 0;
static int   g_beat = 0;
static int   g_toggle_edge = 0;
static int   g_game_inited = 0;
static DWORD g_last_key_poll = 0;
static DWORD g_last_beat = 0;
static DWORD g_last_auto = 0;
static int   g_insta_hits = 0;   /* cells completed by the insta-loot tick */
static int   g_auto_ok = 0;
static int   g_auto_skip = 0;
static int   g_interact_down = 0;
static DWORD g_interact_at = 0;

/* Attach work. Runs once, inline: the reader layer attaches, the driver device
 * opens, the config lands, the swapchain is hooked. All of it is short - the
 * mapper is still waiting on this call - and the discovery bootstrap, which is
 * not, waits for the first frame. */
static void init_once(void) {
    int i;
    {
        LARGE_INTEGER f;
        if (QueryPerformanceFrequency(&f)) g_qpc_freq = f.QuadPart;
    }

    raw_mark("init: entered");
    ilog("==== rr_int attached pid=%u image=%p ====",
         (unsigned)GetCurrentProcessId(), (void*)GetModuleHandleW(NULL));
    /* Every worker in the reader layer runs on this thread from here on. */
    rr_set_no_threads(1);
    rr_force_pid(GetCurrentProcessId());
    rr_attach("ROB RUN.exe");
    raw_mark("init: rr_attach done");
    /* The payload is already inside the game, so its transport is the process
     * itself: direct guarded copies, no device and no handle. This deliberately
     * never probes \Device\WmPort or HKLM\SYSTEM\WmPort, so a driver left over
     * from an older launcher is neither used nor touched by this image. */
    rr_drv_open_self();
    ilog("transport: %s pid=%u", rr_transport(), (unsigned)g_rr_pid);
    cfg_load();
    raw_mark("init: config loaded");
    ilog("cfg: esp=%d boxes=%d names=%d skel=%d health=%d dist=%d range=%d "
         "aim=%d aimkey=%d fov=%d smooth=%d bone=%d aimdist=%d aimmode=%d trig=%d "
         "nearest=%d body=%d silent=%d shead=%d sfire=%d codepatches=%d "
         "menu_key=%d insert_key=%d",
         g_cfg.esp, g_cfg.boxes, g_cfg.names, g_cfg.skeleton, g_cfg.health,
         g_cfg.distance, g_cfg.max_dist, g_cfg.aim, g_cfg.aim_key, g_cfg.aim_fov,
         g_cfg.aim_smooth, g_cfg.aim_bone, g_cfg.aim_dist, g_cfg.aim_mode, g_cfg.trigger,
         g_cfg.aim_nearest_target, g_cfg.aim_nearest_body,
         g_cfg.silent, g_cfg.silent_head, g_cfg.silent_fire_ms, g_cfg.code_patches,
         g_cfg.menu_key, g_cfg.insert_key);
    ilog("cfg: radar=%d range=%d radarloot=%d | loot=%d nodes=%d cont=%d doors=%d "
         "drop=%d veh=%d price=%d | autoloot=%d lootrange=%d key=%d",
         g_cfg.radar, g_cfg.radar_range, g_cfg.radar_loot, g_cfg.loot,
         g_cfg.loot_nodes, g_cfg.containers, g_cfg.doors, g_cfg.dropped,
         g_cfg.vehicle_loot, g_cfg.prices, g_cfg.autoloot,
         g_cfg.autoloot_range, g_cfg.autoloot_key);
    ilog("cfg: ignore dead=%d prone=%d party=%d clan=%d civilian=%d",
         g_cfg.ign_dead, g_cfg.ign_prone, g_cfg.ign_party, g_cfg.ign_clan,
         g_cfg.ign_civilian);
    /* Hooking first: game_init walks the heap for seconds, and nothing draws
     * until Present is ours. */
    for (i = 0; i < 20 && !g_hooked; ++i) {
        g_hooked = hook_install();
        if (!g_hooked) Sleep(100);
    }
    if (!g_hooked) ilog("hook: could not install; module stays resident without drawing");
    else sweep_present_refs(1);
    raw_mark(g_hooked ? "init: hooked" : "init: no hook");

    g_last_beat = GetTickCount();
    g_last_key_poll = g_last_beat;
}

/* Called from on_present, once per presented frame: the old loop body, with the
 * 20 ms and 500 ms cadences kept by the clock instead of by Sleep. */
static void maint_tick(void) {
    DWORD now;

    /* First frame: the discovery bootstrap. It belongs here rather than in
     * DllMain because it can hold the caller for seconds, while the mapper waits
     * for the attach call to return. */
    if (!g_game_inited) {
        int init;
        g_game_inited = 1;
        init = game_init();
        raw_mark("init: game_init done");
        ilog("game_init=%d transport=%s", init, rr_transport());
    }
    /* One discovery pass; the pass keeps its own 500/4000 ms cadence. The cost
     * is logged because a pass that runs long here stalls the frame it runs in. */
    {
        static DWORD last_report;
        DWORD t0 = GetTickCount();
        game_pump();
        t0 = GetTickCount() - t0;
        if (t0 >= 100 && GetTickCount() - last_report >= 3000) {
            last_report = GetTickCount();
            ilog("pump: %lu ms", (unsigned long)t0);
        }
    }

    now = GetTickCount();
    /* Re-assert the panel state after a window change; a no-op otherwise. */
    rr_gate_set_open(g_menu_open);
    if (now - g_last_key_poll >= 20) {
        int key;
        g_last_key_poll = now;
        /* The master switch is a tap: GetAsyncKeyState's bit 0 is set for one
         * poll only, so it is read at most every 20 ms and the edge is tracked. */
        key = GetAsyncKeyState(g_cfg.insert_key) & 1;
        if (key && !g_toggle_edge) {
            LONG v = InterlockedCompareExchange(&g_draw_on, 1, 1) ? 0 : 1;
            InterlockedExchange(&g_draw_on, v);
            /* The menu tick only runs on drawing frames. Leaving the panel
             * open with the overlay off would keep the input gate installed
             * and the game unable to receive input, so close it here. */
            if (!v && g_menu_open) menu_close_panel();
            ilog("hotkey: drawing %s", v ? "on" : "off");
        }
        g_toggle_edge = key;
    }

    /* Auto-loot. The write pass keeps its own 300 ms clock so it never shares a
     * frame with a discovery pass, and it only writes what is already inside
     * loot range. The interact hold is the second half: containers and bodies
     * are opened by the game itself, so the key that would open them is held
     * while one is in reach and released as soon as the frame stops reporting
     * one. */
    if (g_cfg.autoloot && !g_menu_open) {
        if (now - g_last_auto >= 300) {
            int aok = 0, askip = 0;
            g_last_auto = now;
            rr_loot_auto(0, 1, g_cfg.autoloot_range * 100, &aok, &askip);
            g_auto_ok += aok;
            g_auto_skip += askip;
        }
        if (g_cfg.autoloot_key && g_interact_near) {
            if (!g_interact_down) {
                keybd_event((BYTE)g_cfg.autoloot_key, 0, 0, 0);
                g_interact_down = 1;
                g_interact_at = now;
            } else if (now - g_interact_at >= 400) {
                keybd_event((BYTE)g_cfg.autoloot_key, 0, KEYEVENTF_KEYUP, 0);
                g_interact_down = 0;
                g_interact_at = now;
            }
        } else if (g_interact_down && now - g_interact_at >= 60) {
            keybd_event((BYTE)g_cfg.autoloot_key, 0, KEYEVENTF_KEYUP, 0);
            g_interact_down = 0;
        }
    } else if (g_interact_down) {
        keybd_event((BYTE)g_cfg.autoloot_key, 0, KEYEVENTF_KEYUP, 0);
        g_interact_down = 0;
    }

    /* Insta loot is independent of the vacuum: the reveal fast-forward has to
     * tick every frame while a container is open, whether or not auto loot is
     * moving anything. */
    if (g_cfg.insta_loot && !g_menu_open && rr_loot_insta_tick())
        ++g_insta_hits;

    if (now - g_last_beat < 500) return;
    g_last_beat = now;
    ++g_beat;
    /* Present may stay quiet for a while when the process caches the method
     * pointers later than the first sweep, so retry a couple of times until
     * frames start moving. */
    if (g_hooked && !g_frames && g_beat > 0 && g_beat < 12 && (g_beat % 4) == 0)
        sweep_present_refs(0);
    if ((g_beat % 10) == 0) {
        char status[256];
        game_status(status, sizeof status);
        ilog("beat frames=%ld players=%ld draw=%ld | %s",
             (long)g_frames, (long)g_players_seen,
             (long)InterlockedCompareExchange(&g_draw_on, 1, 1), status);
        if (g_qpc_freq && g_prof_frames) {
            const double to_ms = 1000.0 / (double)g_qpc_freq;
            ilog("prof: frames=%u snap=%.2fms draw=%.2fms los=%.2fms text=%.1f/f loot=%.1f/f",
                 g_prof_frames,
                 (double)g_prof_snap_ticks * to_ms / (double)(g_prof_snaps ? g_prof_snaps : 1),
                 (double)g_prof_draw_ticks * to_ms / (double)g_prof_frames,
                 (double)g_prof_los_ticks * to_ms / (double)(g_prof_los_calls ? g_prof_los_calls : 1),
                 (double)g_prof_text_builds / (double)g_prof_frames,
                 (double)g_prof_loot_labels / (double)g_prof_frames);
        }
        g_prof_snap_ticks = g_prof_draw_ticks = g_prof_los_ticks = 0;
        g_prof_frames = g_prof_snaps = g_prof_los_calls = 0;
        g_prof_text_builds = g_prof_loot_labels = 0;
        if (g_cfg.autoloot)
            ilog("loot: auto ok=%d skip=%d near=%d range=%dm",
                 g_auto_ok, g_auto_skip, g_interact_near, g_cfg.autoloot_range);
        if (g_cfg.insta_loot)
            ilog("loot: insta cells=%d", g_insta_hits);
        g_auto_ok = 0;
        g_auto_skip = 0;
        g_insta_hits = 0;
    }
}

extern "C" __declspec(dllexport) BOOL APIENTRY DllMain(HMODULE mod, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        raw_mark("dll: entered");
        DisableThreadLibraryCalls(mod);
        InitializeCriticalSection(&g_log_cs);
        g_log_ready = 1;
        _set_invalid_parameter_handler(invalid_parameter_handler);
        raw_mark("dll: cs ready");
        g_hinst = mod;
        {
            const unsigned char* b = (const unsigned char*)mod;
            const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)b;
            if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(b + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE)
                    g_self_span = nt->OptionalHeader.SizeOfImage;
            }
            raw_mark("dll: span recorded");
        }
        raw_mark("dll: td init ->");
        rr_td_init();
        rr_mem_ok_provider(rr_td_ok);
        raw_mark("dll: td ready");
        ilog("rr_int: DllMain DLL_PROCESS_ATTACH base=%p", (void*)mod);
        raw_mark("dll: logged");
        init_once();

    } else if (reason == DLL_PROCESS_DETACH) {
        rr_gate_remove();
    }
    return TRUE;
}
