/* spoof_traces.c - wipe persistent identity files that link accounts.
 *
 * The game reads its cached device id from disk before it computes any
 * hardware hash.  DevToDev keeps both the current and the previous device
 * identifier in its SQLite database; Sentry keeps an installation GUID in
 * .installation; the EOS SDK and Unity PlayerPrefs keep their own copies.
 * Leaving those in place makes a perfect registry spoof useless because the
 * old id is sent first.
 *
 * Deletions are intentionally not journaled: there is no original file to put
 * back.  apply removes them, restore reports that they cannot be restored.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int remove_recursive(const char* path) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    DWORD attr = GetFileAttributesA(path);

    if (attr == INVALID_FILE_ATTRIBUTES) return 1;      /* already gone */
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", path);
        h = FindFirstFileA(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char child[MAX_PATH * 2];
                if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                    continue;
                _snprintf_s(child, sizeof child, _TRUNCATE, "%s\\%s",
                            path, fd.cFileName);
                (void)remove_recursive(child);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
        if (RemoveDirectoryA(path)) return 1;
        return !sp_exists(path);
    }

    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileA(path)) return 1;
    return !sp_exists(path);
}

static int get_locallow(char* out, size_t cap) {
    char profile[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("USERPROFILE", profile, sizeof profile);
    if (n) {
        _snprintf_s(out, cap, _TRUNCATE, "%s\\AppData\\LocalLow", profile);
        return 1;
    }
    {
        char local[MAX_PATH];
        char* slash;
        if (!GetEnvironmentVariableA("LOCALAPPDATA", local, sizeof local))
            return 0;
        slash = strrchr(local, '\\');
        if (slash) *slash = 0;
        _snprintf_s(out, cap, _TRUNCATE, "%s\\LocalLow", local);
        return 1;
    }
}

static int get_localappdata(char* out, size_t cap) {
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", out, (DWORD)cap);
    return n > 0;
}

static int pattern_match(const char* name, const char* pat) {
    size_t plen = strlen(pat), nlen = strlen(name);
    if (!plen) return 0;
    if (pat[0] == '*')
        return nlen >= plen - 1 &&
               _stricmp(name + nlen - (plen - 1), pat + 1) == 0;
    if (pat[plen - 1] == '*')
        return nlen >= plen - 1 &&
               _strnicmp(name, pat, plen - 1) == 0;
    return _stricmp(name, pat) == 0;
}

/* Remove matching files and directories directly inside one directory. */
static int clean_dir_patterns(const char* dir, const char** patterns,
                              unsigned npat, int verbose) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    int cleaned = 0;

    if (!sp_exists(dir)) return 0;
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    do {
        unsigned i;
        int match = 0;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        for (i = 0; i < npat; ++i) {
            if (pattern_match(fd.cFileName, patterns[i])) { match = 1; break; }
        }
        if (match) {
            char full[MAX_PATH * 2];
            _snprintf_s(full, sizeof full, _TRUNCATE, "%s\\%s",
                        dir, fd.cFileName);
            if (remove_recursive(full)) {
                if (verbose)
                    sp_log(SP_LOG_DEBUG, "traces: removed %s", full);
                ++cleaned;
            } else {
                sp_log(SP_LOG_WARN, "traces: failed to remove %s (%lu)",
                       full, GetLastError());
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return cleaned;
}

static int count_dir_patterns(const char* dir, const char** patterns,
                              unsigned npat) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    int residual = 0;

    if (!sp_exists(dir)) return 0;
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        unsigned i;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        for (i = 0; i < npat; ++i) {
            if (pattern_match(fd.cFileName, patterns[i])) {
                sp_log(SP_LOG_WARN, "traces: residual %s\\%s", dir, fd.cFileName);
                ++residual;
                break;
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return residual;
}

static int delete_hkcu_tree(const char* sub) {
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    RegCloseKey(k);
    return RegDeleteTreeA(HKEY_CURRENT_USER, sub) == ERROR_SUCCESS;
}

static int hkcu_tree_exists(const char* sub) {
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    RegCloseKey(k);
    return 1;
}

static const char* g_trace_patterns[] = {
    "*.db", "*.sqlite", "*.sqlite3",
    ".installation", "*.installation",
    "sentry*", ".sentry-native",
    "devtodev*", "dtd*", "analytics*",
    "deviceid*", "device_id*",
    "*.log", "Player.log", "Player-prev.log", "output_log.txt"
};

static const char* g_residual_patterns[] = {
    "*.db", "*.sqlite", "*.sqlite3",
    ".installation", "*.installation",
    "devtodev*", "dtd*",
    "deviceid*", "device_id*"
};

static int clean_game_root(const char* root, int verbose) {
    static const char* products[] = { "Rob Run", "RobRun" };
    unsigned i;
    int total = 0;

    for (i = 0; i < sizeof products / sizeof products[0]; ++i) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\%s", root, products[i]);
        if (!sp_exists(dir)) continue;
        {
            int n = clean_dir_patterns(dir, g_trace_patterns,
                                       sizeof g_trace_patterns /
                                       sizeof g_trace_patterns[0], verbose);
            if (n) sp_log(SP_LOG_OK, "traces: %d item(s) removed from %s", n, dir);
            total += n;
        }
    }
    return total;
}

/* Unity's LocalLow folder holds analytics and crash caches, not player
 * progress (that lives in the Kefir settings/player_prefs .dat files, which
 * are deliberately left alone).  Only trace-pattern files are removed. */
static int clean_unity_root(const char* root, int verbose) {
    static const char* dirs[] = {
        "Unity\\Kefir_ROB RUN", "Unity\\Kefir_RobRun"
    };
    unsigned i;
    int total = 0;

    for (i = 0; i < sizeof dirs / sizeof dirs[0]; ++i) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\%s", root, dirs[i]);
        if (!sp_exists(dir)) continue;
        {
            int n = clean_dir_patterns(dir, g_trace_patterns,
                                       sizeof g_trace_patterns /
                                       sizeof g_trace_patterns[0], verbose);
            if (n) sp_log(SP_LOG_OK, "traces: %d item(s) removed from %s", n, dir);
            total += n;
        }
    }
    return total;
}

int sp_traces_apply(SP_CTX* c, int restore) {
    char locallow[MAX_PATH], localapp[MAX_PATH];
    int total = 0;

    if (restore) {
        sp_log(SP_LOG_INFO,
               "traces: deleted files cannot be restored (by design)");
        return 1;
    }
    if (!get_locallow(locallow, sizeof locallow) ||
        !get_localappdata(localapp, sizeof localapp)) {
        sp_log(SP_LOG_ERR, "traces: cannot resolve the AppData paths");
        return 0;
    }

    if (c->dry_run) {
        char dir[MAX_PATH * 2];
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\Rob Run", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s", dir);
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\RobRun", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s", dir);
        _snprintf_s(dir, sizeof dir, _TRUNCATE,
                    "%s\\Unity\\Kefir_ROB RUN", locallow);
        sp_log(SP_LOG_INFO, "traces: would clean %s (analytics only)", dir);
        if (c->vectors & VEC_GAMEIDS)
            sp_log(SP_LOG_INFO,
                   "traces: would clean EOS/Sentry/Unity caches and DevToDev "
                   "files; HKCU identity values are rotated, not deleted");
        else
            sp_log(SP_LOG_INFO,
                   "traces: would clean EOS/Sentry/Unity caches, DevToDev files "
                   "and HKCU PlayerPrefs");
        return 1;
    }

    /* 1. Game analytics, crash caches, device id files and logs.  The
     * settings/*.dat and player_prefs/*.dat progress files are not matched. */
    total += clean_game_root(locallow, c->verbose);
    total += clean_game_root(localapp, c->verbose);
    total += clean_unity_root(locallow, c->verbose);

    /* 2. EOS SDK local storage and the Epic launcher cache. */
    {
        static const char* eos_dirs[] = {
            "EpicOnlineServices", "Epic Online Services", "EpicGamesLauncher"
        };
        unsigned i;
        for (i = 0; i < sizeof eos_dirs / sizeof eos_dirs[0]; ++i) {
            char path[MAX_PATH * 2];
            _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s",
                        localapp, eos_dirs[i]);
            if (sp_exists(path) && remove_recursive(path)) {
                sp_log(SP_LOG_OK, "traces: %s removed", eos_dirs[i]);
                ++total;
            }
        }
    }

    /* 3. Sentry global cache. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Sentry", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Sentry global cache removed");
            ++total;
        }
    }

    /* 4. Unity analytics cache. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Unity\\Analytics", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Unity Analytics cache removed");
            ++total;
        }
    }

    /* 5. Kefir temp data. */
    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\Temp\\Kefir", localapp);
        if (sp_exists(path) && remove_recursive(path)) {
            sp_log(SP_LOG_OK, "traces: Kefir temp data removed");
            ++total;
        }
    }

    /* 6. Unity PlayerPrefs and graphics quality under HKCU.  When the gameids
     * vector is selected it rotates the identity values in the Kefir key and
     * keeps the player's settings, so deleting the tree here would undo that
     * and reset every graphics/input preference as a side effect.  Use
     * --no-gameids when the whole key really is wanted gone. */
    if (!(c->vectors & VEC_GAMEIDS)) {
        static const char* keys[] = {
            "Software\\Kefir\\Rob Run", "Software\\Kefir\\RobRun",
            "Software\\Unity\\UnityGraphicsQuality"
        };
        unsigned i;
        for (i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
            if (delete_hkcu_tree(keys[i])) {
                sp_log(SP_LOG_OK, "traces: HKCU %s removed", keys[i]);
                ++total;
            }
        }
    }

    c->traces_cleaned = total;
    sp_log(SP_LOG_OK, "traces: %d item(s) cleaned total", total);
    if (total == 0)
        sp_log(SP_LOG_INFO,
               "traces: nothing found (clean machine or the game was never run)");
    return 1;
}

int sp_traces_verify(SP_CTX* c) {
    char locallow[MAX_PATH], localapp[MAX_PATH];
    int residual = 0;
    (void)c;

    if (!get_locallow(locallow, sizeof locallow) ||
        !get_localappdata(localapp, sizeof localapp)) {
        sp_log(SP_LOG_WARN, "traces: cannot resolve the AppData paths");
        return 0;
    }

    {
        static const char* roots[2];
        unsigned ri;
        roots[0] = locallow;
        roots[1] = localapp;
        for (ri = 0; ri < 2; ++ri) {
            static const char* products[] = { "Rob Run", "RobRun" };
            unsigned pi;
            for (pi = 0; pi < sizeof products / sizeof products[0]; ++pi) {
                char dir[MAX_PATH * 2];
                _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\Kefir\\%s",
                            roots[ri], products[pi]);
                residual += count_dir_patterns(dir, g_residual_patterns,
                                               sizeof g_residual_patterns /
                                               sizeof g_residual_patterns[0]);
            }
        }
    }
    {
        static const char* unity_dirs[] = {
            "Unity\\Kefir_ROB RUN", "Unity\\Kefir_RobRun"
        };
        unsigned i;
        for (i = 0; i < sizeof unity_dirs / sizeof unity_dirs[0]; ++i) {
            char dir[MAX_PATH * 2];
            _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\%s",
                        locallow, unity_dirs[i]);
            residual += count_dir_patterns(dir, g_residual_patterns,
                                           sizeof g_residual_patterns /
                                           sizeof g_residual_patterns[0]);
        }
    }
    if (hkcu_tree_exists("Software\\Kefir\\Rob Run") ||
        hkcu_tree_exists("Software\\Kefir\\RobRun") ||
        hkcu_tree_exists("Software\\Unity\\UnityGraphicsQuality")) {
        sp_log(SP_LOG_WARN, "traces: HKCU PlayerPrefs still present");
        ++residual;
    }

    {
        static const char* global_dirs[] = {
            "EpicOnlineServices", "Epic Online Services", "EpicGamesLauncher",
            "Sentry", "Unity\\Analytics", "Temp\\Kefir"
        };
        unsigned i;
        for (i = 0; i < sizeof global_dirs / sizeof global_dirs[0]; ++i) {
            char path[MAX_PATH * 2];
            _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s",
                        localapp, global_dirs[i]);
            if (sp_exists(path)) {
                sp_log(SP_LOG_WARN, "traces: residual %s", path);
                ++residual;
            }
        }
    }

    sp_log(residual ? SP_LOG_WARN : SP_LOG_OK,
           "traces: RESIDUAL=%d", residual);
    return residual;
}
