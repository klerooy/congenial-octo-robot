/* spoof_gameids.c - reset the identifiers the game caches on disk.
 *
 * The hardware vectors change what the machine reports.  These files are the
 * other half: the game reads a cached installation id before it asks the
 * hardware anything, and a stale Sentry event can carry the pre-spoof Unity id
 * to the backend on the next launch.
 *
 * Reset is deliberately one-way.  Sentry, Unity Connect and the EOS SDK
 * regenerate these values from scratch, so there is no meaningful "original"
 * to restore; the marker only records what was replaced so `verify` can prove
 * that the old strings are gone.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define KEFIR_KEY "Software\\Kefir\\ROB RUN"
#define KEFIR_KEY2 "Software\\Kefir\\RobRun"
#define GAMEIDS_MARKER "gameids.txt"

static int read_text(const char* path, char* out, size_t cap);

/* Read-only variant of sp_progdata_path: `audit` must not create
 * %ProgramData%\\RRSpoof just because it was asked to look. */
static int marker_path(char* out, size_t cap) {
    const char* pd = getenv("ProgramData");
    if (!pd || !pd[0]) pd = "C:\\ProgramData";
    _snprintf_s(out, cap, _TRUNCATE, "%s\\RRSpoof\\%s", pd, GAMEIDS_MARKER);
    return 1;
}

/* The marker holds the pre-reset ids, including the banned Unity id.  Keep it
 * out of plaintext so a file scan does not hand the old identity straight
 * back: "RRG1" followed by the hex of the XORed text.  Obfuscation, not
 * authentication; it exists to remove the obvious string signature. */
#define MARK_MAGIC "RRG1"

static unsigned char mark_ks(size_t i) {
    uint32_t x = 0x9E3779B9u + (uint32_t)i * 0x85EBCA6Bu;
    x ^= x >> 13;
    x *= 0xC2B2AE35u;
    x ^= x >> 16;
    return (unsigned char)x;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int marker_decode(const char* raw, char* text, size_t cap) {
    size_t i, n;
    if (!raw || !raw[0] || cap < 2) return 0;
    if (strncmp(raw, MARK_MAGIC, 4) != 0) {
        /* Legacy plaintext marker from an earlier build. */
        strncpy_s(text, cap, raw, _TRUNCATE);
        return 1;
    }
    for (i = 4, n = 0; raw[i] && raw[i + 1] && n + 1 < cap; i += 2, ++n) {
        int hi = hexval(raw[i]), lo = hexval(raw[i + 1]);
        if (hi < 0 || lo < 0) break;
        text[n] = (char)((((unsigned)hi << 4) | (unsigned)lo) ^ mark_ks(n));
    }
    text[n] = 0;
    return 1;
}

static int marker_read(char* text, size_t cap) {
    char raw[4096];
    char path[MAX_PATH * 2];
    text[0] = 0;
    if (!marker_path(path, sizeof path)) return 0;
    if (!read_text(path, raw, sizeof raw)) return 0;
    return marker_decode(raw, text, cap);
}

static int marker_encode(const char* text, char* enc, size_t cap) {
    size_t i, n = strlen(text);
    if (n > 1000 || cap < 5 || 4 + n * 2 + 1 > cap) return 0;
    memcpy(enc, MARK_MAGIC, 4);
    for (i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)text[i] ^ mark_ks(i);
        sprintf_s(enc + 4 + i * 2, 3, "%02x", c);
    }
    enc[4 + n * 2] = 0;
    return 1;
}

static int marker_write(const char* text) {
    char* path;
    char enc[4 + 2048 + 1];
    int ok;
    if (!marker_encode(text, enc, sizeof enc)) return 0;
    path = sp_progdata_path(GAMEIDS_MARKER);   /* creates the directory */
    ok = path && sp_file_write(path, enc, strlen(enc));
    free(path);
    return ok;
}

/* Delete the marker after a seed rotation.  The next apply writes a fresh one
 * that names the current (already spoofed) id as the old one. */
int sp_gameids_marker_clear(void) {
    char path[MAX_PATH * 2];
    if (!marker_path(path, sizeof path)) return 0;
    if (!sp_exists(path)) return 1;
    return DeleteFileA(path) != 0;
}

/* In-memory round trip for `selftest`: proves the marker verify reads is the
 * one apply wrote, without touching %ProgramData%. */
int sp_gameids_selftest(void) {
    static const char* src =
        "stamp=1\nold_unity=8916135bff9c7dc5ec4863a0b509264597b95301\n"
        "old_sentry_unity=b350f139-927a-4c9d-ba59-c0b5ccaf7479\n";
    char enc[512], dec[256];
    if (!marker_encode(src, enc, sizeof enc)) return 0;
    if (strncmp(enc, MARK_MAGIC, 4) != 0) return 0;
    if (strstr(enc, "8916135b")) return 0;      /* no plaintext leak */
    if (!marker_decode(enc, dec, sizeof dec)) return 0;
    if (strcmp(src, dec) != 0) return 0;
    if (!marker_decode(src, dec, sizeof dec)) return 0;  /* legacy form */
    return strcmp(src, dec) == 0;
}

typedef struct {
    char stamp[32];
    char old_unity[41];
    char old_sentry_unity[64];
    char new_sentry_unity[64];
    char old_sentry_native[64];
    char new_sentry_native[64];
    char old_kefir_install[64];
    char new_kefir_install[64];
} GAMEIDS_MARK;

static int local_low(char* out, size_t cap) {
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

static int local_appdata(char* out, size_t cap) {
    DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", out, (DWORD)cap);
    return n > 0;
}

static int remove_tree(const char* path) {
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    DWORD attr = GetFileAttributesA(path);

    if (attr == INVALID_FILE_ATTRIBUTES) return 1;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", path);
        h = FindFirstFileA(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char child[MAX_PATH * 2];
                if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                    continue;
                _snprintf_s(child, sizeof child, _TRUNCATE, "%s\\%s", path,
                            fd.cFileName);
                (void)remove_tree(child);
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

static int read_text(const char* path, char* out, size_t cap) {
    void* d = NULL;
    size_t n = 0;
    out[0] = 0;
    if (!sp_file_read(path, &d, &n) || !n) { free(d); return 0; }
    if (n >= cap) n = cap - 1;
    memcpy(out, d, n);
    out[n] = 0;
    free(d);
    return 1;
}

static void first_line(char* s) {
    char* p = strchr(s, '\r');
    if (!p) p = strchr(s, '\n');
    if (p) *p = 0;
    while (*s == ' ' || *s == '\t') ++s;
    {
        size_t n = strlen(s);
        while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
    }
}

static void rotate_guid(const char* tag, const char* old, char out[40]) {
    /* Mix the tag with the old value.  Two stores that happen to hold the same
     * GUID must not rotate to the same new one: correlation across Sentry,
     * Unity Connect and the SDK caches would survive the reset. */
    char key[320];
    _snprintf_s(key, sizeof key, _TRUNCATE, "%s\x01%s", tag ? tag : "",
                old ? old : "");
    sp_id_reset(key);
    sp_guid(out);
}

static int reg_bin_str(HKEY k, const char* name, char* out, size_t cap) {
    unsigned char buf[4096];
    DWORD type = 0, n = sizeof buf;
    LSTATUS st = RegQueryValueExA(k, name, NULL, &type, buf, &n);
    size_t i;
    if (st != ERROR_SUCCESS || !n) return 0;
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        int w = WideCharToMultiByte(CP_UTF8, 0, (const wchar_t*)buf, -1,
                                    out, (int)cap, NULL, NULL);
        return w > 0 && out[0] != 0;
    }
    if (type == REG_DWORD && n >= sizeof(DWORD)) {
        DWORD dw;
        memcpy(&dw, buf, sizeof dw);
        _snprintf_s(out, cap, _TRUNCATE, "%lu", dw);
        return 1;
    }
    if (n >= cap) n = (DWORD)cap - 1;
    for (i = 0; i < n; ++i) out[i] = (char)buf[i];
    out[n] = 0;
    for (i = n; i > 0; --i) {
        if (out[i - 1] == 0 || out[i - 1] == '\r' || out[i - 1] == '\n')
            out[i - 1] = 0;
        else
            break;
    }
    return out[0] != 0;
}

static int reg_set_id(HKEY k, const char* name, DWORD old_type,
                      const char* value) {
    if (old_type == REG_SZ || old_type == REG_EXPAND_SZ) {
        wchar_t wide[256];
        int n = MultiByteToWideChar(CP_UTF8, 0, value, -1, wide, 256);
        if (n <= 0) return 0;
        return RegSetValueExA(k, name, 0, old_type, (const BYTE*)wide,
                              (DWORD)n * sizeof(wchar_t)) == ERROR_SUCCESS;
    }
    return RegSetValueExA(k, name, 0, REG_BINARY, (const BYTE*)value,
                          (DWORD)strlen(value) + 1) == ERROR_SUCCESS;
}

static DWORD reg_type(HKEY k, const char* name) {
    DWORD type = 0;
    if (RegQueryValueExA(k, name, NULL, &type, NULL, NULL) != ERROR_SUCCESS)
        return REG_BINARY;
    return type;
}

static void make_session_id(char out[24]) {
    unsigned char b[8];
    unsigned long long v;
    sp_id_bytes(b, sizeof b);
    memcpy(&v, b, sizeof v);
    v %= 10000000000000000000ull;
    _snprintf_s(out, 24, _TRUNCATE, "%019llu", v);
}

/* Rotate only the identity values.  The graphics/quality values in the same
 * key are left alone; the old traces vector deleted the whole key and reset
 * the player's settings as a side effect. */
static int rotate_kefir(SP_CTX* c, GAMEIDS_MARK* m) {
    static const char* keys[] = { KEFIR_KEY, KEFIR_KEY2 };
    unsigned ki;
    int changed = 0;

    for (ki = 0; ki < sizeof keys / sizeof keys[0]; ++ki) {
        HKEY k;
        DWORD i;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, keys[ki], 0,
                          KEY_READ | KEY_SET_VALUE, &k) != ERROR_SUCCESS)
            continue;
        for (i = 0; i < 256; ++i) {
            char name[512];
            DWORD nl = sizeof name;
            char old[512], newid[64];
            if (RegEnumValueA(k, i, name, &nl, NULL, NULL, NULL, NULL) !=
                ERROR_SUCCESS)
                break;
            old[0] = 0;
            (void)reg_bin_str(k, name, old, sizeof old);

            if (!_strnicmp(name, "unity_connect.installation_id", 29)) {
                if (old[0] && !m->old_kefir_install[0])
                    strncpy_s(m->old_kefir_install,
                              sizeof m->old_kefir_install, old, _TRUNCATE);
                rotate_guid("gameids-kefir-install", old, newid);
                if (c->dry_run) {
                    sp_log(SP_LOG_INFO, "gameids: %s: %s -> %s (dry run)",
                           name, old[0] ? old : "(empty)", newid);
                } else if (reg_set_id(k, name, reg_type(k, name), newid)) {
                    sp_log(SP_LOG_INFO, "gameids: %s -> %s", name, newid);
                    if (!m->new_kefir_install[0])
                        strncpy_s(m->new_kefir_install,
                                  sizeof m->new_kefir_install, newid, _TRUNCATE);
                    ++changed;
                } else {
                    sp_log(SP_LOG_WARN, "gameids: %s write failed", name);
                }
            } else if (!_strnicmp(name, "unity_connect.session_id", 24) ||
                       !_strnicmp(name, "unity_connect.mega_session_id", 29)) {
                rotate_guid("gameids-kefir-session", old, newid);
                if (c->dry_run) {
                    sp_log(SP_LOG_INFO, "gameids: %s rotated (dry run)", name);
                } else if (reg_set_id(k, name, reg_type(k, name), newid)) {
                    sp_log(SP_LOG_DEBUG, "gameids: %s -> %s", name, newid);
                    ++changed;
                }
            } else if (!_strnicmp(name, "unity.player_sessionid", 22)) {
                make_session_id(newid);
                if (c->dry_run) {
                    sp_log(SP_LOG_INFO, "gameids: %s rotated (dry run)", name);
                } else if (reg_set_id(k, name, reg_type(k, name), newid)) {
                    sp_log(SP_LOG_DEBUG, "gameids: %s -> %s", name, newid);
                    ++changed;
                }
            } else if (!_strnicmp(name, "unity.player_session_count", 26)) {
                /* Unity writes ints as a NUL-terminated string in this build
                 * (REG_BINARY "1\\0"); preserve the existing type. */
                if (!c->dry_run) {
                    DWORD type = reg_type(k, name);
                    int wrote;
                    if (type == REG_DWORD) {
                        DWORD zero = 0;
                        wrote = RegSetValueExA(k, name, 0, REG_DWORD,
                                               (const BYTE*)&zero,
                                               sizeof zero) == ERROR_SUCCESS;
                    } else {
                        wrote = RegSetValueExA(k, name, 0, type,
                                               (const BYTE*)"0", 2) ==
                                ERROR_SUCCESS;
                    }
                    if (wrote) {
                        sp_log(SP_LOG_DEBUG, "gameids: %s -> 0", name);
                        ++changed;
                    }
                }
            }
        }
        RegCloseKey(k);
    }
    return changed;
}

static int rotate_sentry_unity(SP_CTX* c, GAMEIDS_MARK* m) {
    char ll[MAX_PATH], root[MAX_PATH * 2], search[MAX_PATH * 2];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int changed = 0;

    if (!local_low(ll, sizeof ll)) return 0;
    _snprintf_s(root, sizeof root, _TRUNCATE, "%s\\Kefir\\ROB RUN\\Sentry", ll);
    if (!sp_exists(root)) {
        sp_log(SP_LOG_INFO,
               "gameids: Sentry Unity cache absent - it will be created with a fresh id");
        return 0;
    }
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", root);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char dir[MAX_PATH * 2], inst[MAX_PATH * 2], sess[MAX_PATH * 2];
        char old[128] = "", guid[40];
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\%s", root, fd.cFileName);
        _snprintf_s(inst, sizeof inst, _TRUNCATE, "%s\\.installation", dir);
        _snprintf_s(sess, sizeof sess, _TRUNCATE, "%s\\.session", dir);
        if (!read_text(inst, old, sizeof old)) {
            /* Sentry may keep unrelated subdirectories under this root; only
             * rewrite the ones that actually carry an installation id. */
            continue;
        }
        first_line(old);
        if (!m->old_sentry_unity[0])
            strncpy_s(m->old_sentry_unity, sizeof m->old_sentry_unity, old,
                      _TRUNCATE);
        rotate_guid("gameids-sentry-unity", old, guid);
        if (c->dry_run) {
            sp_log(SP_LOG_INFO,
                   "gameids: Sentry Unity %s: %s -> %s (dry run)",
                   fd.cFileName, old[0] ? old : "(empty)", guid);
        } else {
            if (sp_file_write(inst, guid, 36)) {
                sp_log(SP_LOG_INFO, "gameids: Sentry Unity installation -> %s",
                       guid);
                if (!m->new_sentry_unity[0])
                    strncpy_s(m->new_sentry_unity,
                              sizeof m->new_sentry_unity, guid, _TRUNCATE);
                ++changed;
            } else {
                sp_log(SP_LOG_WARN, "gameids: cannot rewrite %s", inst);
            }
            (void)DeleteFileA(sess);
            {
                char proc[MAX_PATH * 2];
                _snprintf_s(proc, sizeof proc, _TRUNCATE, "%s\\__processing",
                            dir);
                (void)remove_tree(proc);
            }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return changed || c->dry_run;
}

static int rotate_sentry_native(SP_CTX* c, GAMEIDS_MARK* m) {
    char ll[MAX_PATH], root[MAX_PATH * 2], path[MAX_PATH * 2];
    char old[128] = "", guid[40], hex[33], content[96];
    unsigned char rnd[16];

    if (!local_low(ll, sizeof ll)) return 0;
    _snprintf_s(root, sizeof root, _TRUNCATE,
                "%s\\Kefir\\ROB RUN\\.sentry-native", ll);
    if (!sp_exists(root)) {
        sp_log(SP_LOG_INFO,
               "gameids: Sentry native cache absent - it will be created with a fresh id");
        return 0;
    }
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\installation_id", root);
    if (read_text(path, old, sizeof old)) {
        first_line(old);
        if (!m->old_sentry_native[0])
            strncpy_s(m->old_sentry_native, sizeof m->old_sentry_native, old,
                      _TRUNCATE);
    }
    rotate_guid("gameids-sentry-native", old, guid);
    sp_id_bytes(rnd, sizeof rnd);
    sp_hex(rnd, sizeof rnd, hex);
    _snprintf_s(content, sizeof content, _TRUNCATE, "%s\n%s\n", guid, hex);
    if (c->dry_run) {
        sp_log(SP_LOG_INFO,
               "gameids: Sentry native installation %s -> %s (dry run)",
               old[0] ? old : "(empty)", guid);
    } else if (sp_file_write(path, content, strlen(content))) {
        sp_log(SP_LOG_INFO, "gameids: Sentry native installation -> %s", guid);
        strncpy_s(m->new_sentry_native, sizeof m->new_sentry_native, guid,
                  _TRUNCATE);
    } else {
        sp_log(SP_LOG_WARN, "gameids: cannot rewrite %s", path);
        return 0;
    }

    /* Queued crash reports carry the old device context.  Drop them before the
     * SDK gets a chance to upload on the next launch. */
    if (!c->dry_run) {
        char search[MAX_PATH * 2];
        WIN32_FIND_DATAA fd;
        HANDLE h;
        _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*.run", root);
        h = FindFirstFileA(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char run[MAX_PATH * 2];
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                _snprintf_s(run, sizeof run, _TRUNCATE, "%s\\%s", root,
                            fd.cFileName);
                if (remove_tree(run))
                    sp_log(SP_LOG_DEBUG, "gameids: dropped %s", run);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    }
    return 1;
}

static int remove_known_dir(const char* base, const char* name, int verbose) {
    char path[MAX_PATH * 2];
    if (!base || !base[0]) return 0;
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", base, name);
    if (!sp_exists(path)) return 0;
    if (remove_tree(path)) {
        if (verbose) sp_log(SP_LOG_INFO, "gameids: %s removed", path);
        return 1;
    }
    sp_log(SP_LOG_WARN, "gameids: cannot remove %s", path);
    return 0;
}

/* DevToDev (and Unity's device-id helper) name their SQLite database and
 * token after the SDK, not with a fixed extension.  Match by prefix so a
 * version bump that changes ".db" to ".sqlite" is still covered. */
static int remove_device_prefixes(const char* dir, int verbose) {
    static const char* prefixes[] = {
        "devtodev", "dtd", "deviceid", "device_id"
    };
    WIN32_FIND_DATAA fd;
    HANDLE h;
    char search[MAX_PATH * 2];
    int n = 0;

    if (!dir || !dir[0] || !sp_exists(dir)) return 0;
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char path[MAX_PATH * 2];
        unsigned i;
        int match = 0;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        for (i = 0; i < sizeof prefixes / sizeof prefixes[0]; ++i)
            if (!_strnicmp(fd.cFileName, prefixes[i], strlen(prefixes[i]))) {
                match = 1;
                break;
            }
        if (!match) continue;
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", dir, fd.cFileName);
        if (remove_tree(path)) {
            sp_log(SP_LOG_INFO, "gameids: %s removed", path);
            ++n;
        } else {
            sp_log(SP_LOG_WARN, "gameids: cannot remove %s", path);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    (void)verbose;
    return n;
}

int sp_gameids_apply(SP_CTX* c, int restore) {
    GAMEIDS_MARK m;
    char ll[MAX_PATH], la[MAX_PATH];
    int changed = 0;

    memset(&m, 0, sizeof m);
    if (restore) {
        sp_log(SP_LOG_INFO,
               "gameids: caches regenerate on the next launch and cannot be "
               "restored (by design)");
        return 1;
    }
    if (!local_low(ll, sizeof ll) || !local_appdata(la, sizeof la)) {
        sp_log(SP_LOG_ERR, "gameids: cannot resolve the AppData paths");
        return 0;
    }
    if (sp_game_running() && !c->dry_run) {
        sp_log(SP_LOG_ERR,
               "gameids: ROB RUN is running - close the game and the Steam "
               "overlay before resetting the caches");
        return 0;
    }
    (void)sp_unity_baseline_read(m.old_unity);

    {
        char path[MAX_PATH * 2];
        _snprintf_s(path, sizeof path, _TRUNCATE,
                    "%s\\Kefir\\ROB RUN", ll);
        if (c->dry_run)
            sp_log(SP_LOG_INFO, "gameids: would reset Sentry/EOS/DevToDev under %s",
                   path);
    }

    changed += rotate_sentry_unity(c, &m);
    changed += rotate_sentry_native(c, &m);
    changed += rotate_kefir(c, &m);

    /* EOS keeps the Epic device id here; the SDK recreates the directory.
     * The global %LOCALAPPDATA%\Sentry cache is deliberately left to the
     * traces vector: it is shared with other Sentry-instrumented games.
     * These two helpers delete, so they must never run in a dry run. */
    if (!c->dry_run) {
        changed += remove_known_dir(la, "EpicOnlineServices", c->verbose);
        changed += remove_known_dir(la, "Epic Online Services", c->verbose);
        changed += remove_known_dir(ll, "EpicOnlineServices", c->verbose);

        /* DevToDev's cached token/database, if this build wrote one. */
        {
            char root[MAX_PATH * 2];
            _snprintf_s(root, sizeof root, _TRUNCATE, "%s\\Kefir\\ROB RUN", ll);
            changed += remove_device_prefixes(root, c->verbose);
            _snprintf_s(root, sizeof root, _TRUNCATE, "%s\\Kefir\\ROB RUN", la);
            changed += remove_device_prefixes(root, c->verbose);
        }
    } else {
        sp_log(SP_LOG_INFO,
               "gameids: EOS/DevToDev device caches would be removed (dry run)");
        sp_log(SP_LOG_OK, "gameids: dry run - nothing written");
        return 1;
    }

    if (!changed) {
        sp_log(SP_LOG_INFO,
               "gameids: no cached identity found (clean machine or first run)");
        return 1;
    }

    {
        char buf[768];
        _snprintf_s(m.stamp, sizeof m.stamp, _TRUNCATE, "%llu",
                    (unsigned long long)time(NULL));
        _snprintf_s(buf, sizeof buf, _TRUNCATE,
                    "stamp=%s\nold_unity=%s\nold_sentry_unity=%s\n"
                    "new_sentry_unity=%s\nold_sentry_native=%s\n"
                    "new_sentry_native=%s\nold_kefir_install=%s\n"
                    "new_kefir_install=%s\n",
                    m.stamp, m.old_unity, m.old_sentry_unity,
                    m.new_sentry_unity, m.old_sentry_native,
                    m.new_sentry_native, m.old_kefir_install,
                    m.new_kefir_install);
        /* The directory is created by sp_progdata_path during the journal
         * writes; create it explicitly for a gameids-only apply. */
        if (!marker_write(buf))
            sp_log(SP_LOG_WARN, "gameids: cannot write the reset marker");
    }
    sp_log(SP_LOG_OK, "gameids: %d cache item(s) reset", changed);
    return 1;
}

static void marker_get(const char* text, const char* key, char* out,
                       size_t cap) {
    const char* p = text;
    size_t kl = strlen(key);
    out[0] = 0;
    while (p && *p) {
        const char* nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len > kl && !_strnicmp(p, key, kl) && p[kl] == '=') {
            size_t n = len - kl - 1;
            if (n >= cap) n = cap - 1;
            memcpy(out, p + kl + 1, n);
            out[n] = 0;
            return;
        }
        p = nl ? nl + 1 : NULL;
    }
}

static int value_contains(const char* path, const char* needle) {
    unsigned char* buf = NULL;
    size_t n = 0;
    int found = 0;
    if (!needle || !needle[0]) return 0;
    if (!sp_file_read(path, (void**)&buf, &n) || !n) { free(buf); return 0; }
    {
        size_t m = strlen(needle), i;
        for (i = 0; i + m <= n; ++i) {
            if (!memcmp(buf + i, needle, m)) { found = 1; break; }
        }
    }
    free(buf);
    return found;
}

int sp_gameids_verify(SP_CTX* c) {
    char text[1024] = "";
    char old_unity[41] = "", old_su[64] = "", old_sn[64] = "", old_ki[64] = "";
    int residual = 0;
    (void)c;

    (void)marker_read(text, sizeof text);
    if (!text[0]) {
        /* Cleanup-like vector: no marker is "not applied", not a drift.  A
         * plain verify after restore must still pass. */
        sp_log(SP_LOG_INFO, "gameids: no reset marker (not applied)");
        return 0;
    }
    marker_get(text, "old_unity", old_unity, sizeof old_unity);
    marker_get(text, "old_sentry_unity", old_su, sizeof old_su);
    marker_get(text, "old_sentry_native", old_sn, sizeof old_sn);
    marker_get(text, "old_kefir_install", old_ki, sizeof old_ki);

    {
        char ll[MAX_PATH], root[MAX_PATH * 2], search[MAX_PATH * 2];
        WIN32_FIND_DATAA fd;
        HANDLE h;
        if (local_low(ll, sizeof ll)) {
            _snprintf_s(root, sizeof root, _TRUNCATE,
                        "%s\\Kefir\\ROB RUN\\Sentry", ll);
            _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", root);
            h = FindFirstFileA(search, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    char inst[MAX_PATH * 2], val[128] = "";
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                        continue;
                    _snprintf_s(inst, sizeof inst, _TRUNCATE,
                                "%s\\%s\\.installation", root, fd.cFileName);
                    if (read_text(inst, val, sizeof val)) {
                        first_line(val);
                        if (old_su[0] && !_stricmp(val, old_su)) {
                            sp_log(SP_LOG_WARN,
                                   "gameids: old Sentry Unity id still at %s",
                                   inst);
                            ++residual;
                        }
                    }
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }

            _snprintf_s(root, sizeof root, _TRUNCATE,
                        "%s\\Kefir\\ROB RUN\\.sentry-native", ll);
            {
                char inst[MAX_PATH * 2], val[128] = "";
                _snprintf_s(inst, sizeof inst, _TRUNCATE,
                            "%s\\installation_id", root);
                if (read_text(inst, val, sizeof val)) {
                    first_line(val);
                    if (old_sn[0] && !_stricmp(val, old_sn)) {
                        sp_log(SP_LOG_WARN,
                               "gameids: old Sentry native id still at %s", inst);
                        ++residual;
                    }
                }
            }
            _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*.run", root);
            h = FindFirstFileA(search, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    char ev[MAX_PATH * 2];
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                        continue;
                    _snprintf_s(ev, sizeof ev, _TRUNCATE,
                                "%s\\%s\\__sentry-event", root, fd.cFileName);
                    if (((sp_journal_exists(JV_SMBIOS) ||
                          sp_journal_exists(JV_WINID)) &&
                         old_unity[0] && value_contains(ev, old_unity)) ||
                        (old_su[0] && value_contains(ev, old_su))) {
                        sp_log(SP_LOG_WARN,
                               "gameids: queued Sentry event still carries an "
                               "old id: %s", ev);
                        ++residual;
                    }
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
        }
    }

    {
        HKEY k;
        static const char* keys[] = { KEFIR_KEY, KEFIR_KEY2 };
        unsigned i;
        for (i = 0; i < sizeof keys / sizeof keys[0]; ++i) {
            if (RegOpenKeyExA(HKEY_CURRENT_USER, keys[i], 0, KEY_READ, &k) !=
                ERROR_SUCCESS)
                continue;
            {
                DWORD n = 0, j;
                char name[512];
                char val[512];
                for (j = 0; j < 256; ++j) {
                    DWORD nl = sizeof name;
                    if (RegEnumValueA(k, j, name, &nl, NULL, NULL, NULL, NULL) !=
                        ERROR_SUCCESS)
                        break;
                    if (_strnicmp(name, "unity_connect.installation_id", 29))
                        continue;
                    val[0] = 0;
                    if (reg_bin_str(k, name, val, sizeof val) && old_ki[0] &&
                        !_stricmp(val, old_ki)) {
                        sp_log(SP_LOG_WARN,
                               "gameids: old Kefir installation id still in HKCU");
                        ++residual;
                    }
                }
            }
            RegCloseKey(k);
        }
    }

    sp_log(residual ? SP_LOG_WARN : SP_LOG_OK,
           "gameids: RESIDUAL=%d", residual);
    return residual;
}

static void audit_reg_ids(const char* key) {
    HKEY k;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, key, 0, KEY_READ, &k) !=
        ERROR_SUCCESS)
        return;
    {
        DWORD i;
        char name[512], val[512];
        for (i = 0; i < 256; ++i) {
            DWORD nl = sizeof name;
            if (RegEnumValueA(k, i, name, &nl, NULL, NULL, NULL, NULL) !=
                ERROR_SUCCESS)
                break;
            if (_strnicmp(name, "unity_connect.installation_id", 29) &&
                _strnicmp(name, "unity_connect.mega_session_id", 29))
                continue;
            val[0] = 0;
            if (reg_bin_str(k, name, val, sizeof val))
                sp_log(SP_LOG_INFO, "  HKCU\\%s\\%s = %s", key, name, val);
        }
    }
    RegCloseKey(k);
}

void sp_gameids_audit(void) {
    char ll[MAX_PATH], la[MAX_PATH], path[MAX_PATH * 2];
    char text[1024] = "";
    char v[128];

    sp_log(SP_LOG_INFO, "audit: game-side identity caches");
    if (!local_low(ll, sizeof ll) || !local_appdata(la, sizeof la)) {
        sp_log(SP_LOG_WARN, "  AppData paths unreadable");
        return;
    }
    if (sp_game_running())
        sp_log(SP_LOG_WARN,
               "  ROB RUN is running - caches are locked and the ids below are live");

    _snprintf_s(path, sizeof path, _TRUNCATE,
                "%s\\Kefir\\ROB RUN\\Sentry", ll);
    if (sp_exists(path)) {
        char search[MAX_PATH * 2];
        WIN32_FIND_DATAA fd;
        HANDLE h;
        _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*", path);
        h = FindFirstFileA(search, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                char inst[MAX_PATH * 2];
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    continue;
                _snprintf_s(inst, sizeof inst, _TRUNCATE,
                            "%s\\%s\\.installation", path, fd.cFileName);
                if (read_text(inst, v, sizeof v)) {
                    first_line(v);
                    sp_log(SP_LOG_INFO, "  Sentry Unity installation = %s", v);
                }
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    } else {
        sp_log(SP_LOG_INFO, "  Sentry Unity installation = absent");
    }

    _snprintf_s(path, sizeof path, _TRUNCATE,
                "%s\\Kefir\\ROB RUN\\.sentry-native\\installation_id", ll);
    if (read_text(path, v, sizeof v)) {
        first_line(v);
        sp_log(SP_LOG_INFO, "  Sentry native installation = %s", v);
    } else {
        sp_log(SP_LOG_INFO, "  Sentry native installation = absent");
    }

    audit_reg_ids(KEFIR_KEY);
    audit_reg_ids(KEFIR_KEY2);

    _snprintf_s(path, sizeof path, _TRUNCATE,
                "%s\\EpicOnlineServices", la);
    sp_log(SP_LOG_INFO, "  EOS device cache = %s",
           sp_exists(path) ? "present" : "absent");

    (void)marker_read(text, sizeof text);
    if (text[0]) {
        char oldu[41] = "", newsu[64] = "", oldsu[64] = "";
        marker_get(text, "old_unity", oldu, sizeof oldu);
        marker_get(text, "old_sentry_unity", oldsu, sizeof oldsu);
        marker_get(text, "new_sentry_unity", newsu, sizeof newsu);
        sp_log(SP_LOG_INFO,
               "  last reset: Unity id %s -> Sentry installation %s",
               oldu[0] ? oldu : "(none)", newsu[0] ? newsu : "(none)");
        if (oldsu[0])
            sp_log(SP_LOG_DEBUG, "  previous Sentry Unity id = %s", oldsu);
    } else {
        sp_log(SP_LOG_INFO, "  last reset = none (gameids not applied)");
    }
}
