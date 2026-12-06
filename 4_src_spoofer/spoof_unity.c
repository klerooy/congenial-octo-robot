/* spoof_unity.c - the Unity Windows device id, made visible.
 *
 * Unity documents deviceUniqueIdentifier for Windows Standalone as a hash of
 * the concatenation of three Computer System Hardware properties:
 *
 *   Win32_BaseBoard::SerialNumber
 *   Win32_BIOS::SerialNumber
 *   Win32_OperatingSystem::SerialNumber
 *
 * On this build the hash is SHA1 over the UTF-8 concatenation with no
 * separator; the audit verifies that by reproducing the value the game put in
 * Sentry.  All three strings arrive through WMI, so a registry spoof that the
 * provider did not pick up leaves the banned id fully live even when every
 * vector reports success.  The baseline recorded before apply turns that into
 * a hard preflight failure instead of another silent ban.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

#define UNITY_BASELINE "unity_id.orig"
#define UNITY_BASELINE_MAGIC "RRU1"

/* The baseline is the one file that would otherwise hold the banned Unity id
 * in plaintext next to the spoofed machine.  Encode it with a fixed XOR
 * keystream + hex so a file/string scan does not match the id; the value is
 * only ever compared for equality, so nothing is lost.  Obfuscation, not
 * authentication. */
static unsigned char ubase_ks(size_t i) {
    uint32_t x = 0xC2B2AE35u + (uint32_t)i * 0x27D4EB2Fu;
    x ^= x >> 16;
    x *= 0x7FEB352Du;
    x ^= x >> 15;
    return (unsigned char)x;
}

static int ubase_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int ubase_hex40(const char* s) {
    int i;
    for (i = 0; i < 40; ++i)
        if (ubase_hexval(s[i]) < 0) return 0;
    return 1;
}

static void ubase_encode(const char id[41], char out[85]) {
    size_t i;
    memcpy(out, UNITY_BASELINE_MAGIC, 4);
    for (i = 0; i < 40; ++i)
        sprintf_s(out + 4 + i * 2, 3, "%02x",
                  (unsigned char)id[i] ^ ubase_ks(i));
    out[84] = 0;
}

static int ubase_decode(const char* raw, size_t n, char out[41]) {
    size_t i;
    out[0] = 0;
    if (n >= 84 && !strncmp(raw, UNITY_BASELINE_MAGIC, 4)) {
        for (i = 0; i < 40; ++i) {
            int hi = ubase_hexval(raw[4 + i * 2]);
            int lo = ubase_hexval(raw[5 + i * 2]);
            if (hi < 0 || lo < 0) return 0;
            out[i] = (char)((((unsigned)hi << 4) | (unsigned)lo) ^
                            ubase_ks(i));
        }
        out[40] = 0;
        return ubase_hex40(out);
    }
    /* Legacy plaintext baseline from an earlier build. */
    if (n < 40) return 0;
    memcpy(out, raw, 40);
    out[40] = 0;
    return ubase_hex40(out);
}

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

/* create=0 builds the path without creating %ProgramData%\RRSpoof, so `audit`
 * stays read-only on a machine where the tool has never run. */
static int baseline_path(char* out, size_t cap, int create) {
    const char* pd;
    if (create) {
        char* p = sp_progdata_path(UNITY_BASELINE);
        if (!p) return 0;
        strncpy_s(out, cap, p, _TRUNCATE);
        free(p);
        return 1;
    }
    pd = getenv("ProgramData");
    if (!pd || !pd[0]) pd = "C:\\ProgramData";
    _snprintf_s(out, cap, _TRUNCATE, "%s\\RRSpoof\\%s", pd, UNITY_BASELINE);
    return 1;
}

int sp_unity_id_compute(char out[41], char* board, size_t board_cap,
                        char* bios, size_t bios_cap, char* os, size_t os_cap) {
    char b[256] = "", s[256] = "", o[256] = "";
    char cat[800];

    if (!out) return 0;
    out[0] = 0;
    if (board && board_cap) board[0] = 0;
    if (bios && bios_cap) bios[0] = 0;
    if (os && os_cap) os[0] = 0;
    if (!sp_wmi_get_str(L"Win32_BaseBoard", L"SerialNumber", b, sizeof b))
        return 0;
    if (!sp_wmi_get_str(L"Win32_BIOS", L"SerialNumber", s, sizeof s))
        return 0;
    if (!sp_wmi_get_str(L"Win32_OperatingSystem", L"SerialNumber", o,
                        sizeof o))
        return 0;
    _snprintf_s(cat, sizeof cat, _TRUNCATE, "%s%s%s", b, s, o);
    if (!sp_sha1_hex(cat, strlen(cat), out)) return 0;
    if (board && board_cap) strncpy_s(board, board_cap, b, _TRUNCATE);
    if (bios && bios_cap) strncpy_s(bios, bios_cap, s, _TRUNCATE);
    if (os && os_cap) strncpy_s(os, os_cap, o, _TRUNCATE);
    return 1;
}

int sp_unity_baseline_save(void) {
    char id[41], enc[85], path[MAX_PATH * 2];
    if (!baseline_path(path, sizeof path, 0)) return 0;
    if (sp_exists(path)) {
        /* Keep the first, unspoofed value; rewrite a legacy plaintext file in
         * the encoded form so the banned id does not stay readable. */
        if (sp_unity_baseline_read(id)) {
            ubase_encode(id, enc);
            (void)sp_file_write(path, enc, 84);
        }
        return 1;
    }
    if (!sp_unity_id_compute(id, NULL, 0, NULL, 0, NULL, 0)) return 0;
    if (!baseline_path(path, sizeof path, 1)) return 0;
    ubase_encode(id, enc);
    return sp_file_write(path, enc, 84);
}

int sp_unity_baseline_read(char out[41]) {
    char path[MAX_PATH * 2];
    char raw[256];
    void* d = NULL;
    size_t n = 0;
    int ok = 0;

    if (!out) return 0;
    out[0] = 0;
    if (!baseline_path(path, sizeof path, 0) || !sp_exists(path)) return 0;
    if (sp_file_read(path, &d, &n) && n >= 40) {
        if (n > sizeof raw - 1) n = sizeof raw - 1;
        memcpy(raw, d, n);
        raw[n] = 0;
        ok = ubase_decode(raw, n, out);
    }
    free(d);
    return ok;
}

int sp_unity_baseline_clear(void) {
    char path[MAX_PATH * 2];
    if (!baseline_path(path, sizeof path, 0)) return 0;
    if (!sp_exists(path)) return 1;
    return DeleteFileA(path) != 0;
}

int sp_unity_id_unchanged(void) {
    char cur[41], base[41];
    if (!sp_unity_baseline_read(base)) return 0;   /* no baseline: unknown */
    if (!sp_unity_id_compute(cur, NULL, 0, NULL, 0, NULL, 0)) return 0;
    return _stricmp(cur, base) == 0;
}

/* In-memory check that the encoded baseline round-trips and no longer holds
 * the id as plaintext.  `selftest` runs it without touching %ProgramData%. */
int sp_unity_selftest(void) {
    static const char* id =
        "8916135bff9c7dc5ec4863a0b509264597b95301";
    char enc[85], dec[41];
    ubase_encode(id, enc);
    if (strncmp(enc, UNITY_BASELINE_MAGIC, 4) != 0) return 0;
    if (strstr(enc, id)) return 0;
    if (!ubase_decode(enc, strlen(enc), dec)) return 0;
    if (_stricmp(dec, id) != 0) return 0;
    if (!ubase_decode(id, strlen(id), dec)) return 0;   /* legacy form */
    return _stricmp(dec, id) == 0;
}

static int read_all(const char* path, unsigned char** out, size_t* out_n) {
    void* d = NULL;
    size_t n = 0;
    if (!sp_file_read(path, &d, &n) || !n) { free(d); return 0; }
    *out = (unsigned char*)d;
    *out_n = n;
    return 1;
}

static const unsigned char* find_bytes(const unsigned char* hay, size_t n,
                                       const char* needle) {
    size_t m = strlen(needle), i;
    if (!m || n < m) return NULL;
    for (i = 0; i + m <= n; ++i)
        if (!memcmp(hay + i, needle, m)) return hay + i;
    return NULL;
}

/* MessagePack stores the id as a length byte followed by the string.  Scanning
 * for the first run of the right shape is enough and survives SDK format
 * changes that leave the field name alone. */
static int scan_shape(const unsigned char* p, const unsigned char* end,
                      char* out, int len, int guid) {
    while (p + len <= end) {
        int i, ok = 1;
        for (i = 0; i < len; ++i) {
            unsigned char c = p[i];
            if (guid && (i == 8 || i == 13 || i == 18 || i == 23)) {
                if (c != '-') { ok = 0; break; }
            } else if (!isxdigit(c)) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            memcpy(out, p, (size_t)len);
            out[len] = 0;
            return 1;
        }
        ++p;
    }
    return 0;
}

static int sentry_event_ids(char* device, char* game_uid) {
    char ll[MAX_PATH], dir[MAX_PATH * 2], search[MAX_PATH * 2];
    char best[MAX_PATH * 2] = "";
    FILETIME best_ft;
    WIN32_FIND_DATAA fd;
    HANDLE h;
    unsigned char* buf = NULL;
    size_t n = 0;
    int ok = 0;

    if (device) device[0] = 0;
    if (game_uid) game_uid[0] = 0;
    best_ft.dwLowDateTime = 0;
    best_ft.dwHighDateTime = 0;
    if (!local_low(ll, sizeof ll)) return 0;
    _snprintf_s(dir, sizeof dir, _TRUNCATE,
                "%s\\Kefir\\ROB RUN\\.sentry-native", ll);
    _snprintf_s(search, sizeof search, _TRUNCATE, "%s\\*.run", dir);
    h = FindFirstFileA(search, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        char ev[MAX_PATH * 2];
        WIN32_FILE_ATTRIBUTE_DATA wa;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, "..")) continue;
        _snprintf_s(ev, sizeof ev, _TRUNCATE, "%s\\%s\\__sentry-event",
                    dir, fd.cFileName);
        if (!GetFileAttributesExA(ev, GetFileExInfoStandard, &wa)) continue;
        if (CompareFileTime(&wa.ftLastWriteTime, &best_ft) >= 0) {
            best_ft = wa.ftLastWriteTime;
            strncpy_s(best, sizeof best, ev, _TRUNCATE);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    if (!best[0] || !read_all(best, &buf, &n)) return 0;
    {
        const unsigned char* hit = find_bytes(buf, n, "device_unique_identifier");
        if (hit) {
            const unsigned char* p = hit + strlen("device_unique_identifier");
            if (device) ok |= scan_shape(p, buf + n, device, 40, 0);
        }
        hit = find_bytes(buf, n, "game.uid");
        if (hit) {
            const unsigned char* p = hit + strlen("game.uid");
            if (game_uid) ok |= scan_shape(p, buf + n, game_uid, 36, 1);
        }
    }
    free(buf);
    return ok;
}

void sp_unity_id_audit(void) {
    char b[256] = "", s[256] = "", o[256] = "", id[41] = "", base[41] = "";
    char dev[41] = "", uid[41] = "";
    int have, have_base;

    sp_log(SP_LOG_INFO, "audit: Unity deviceUniqueIdentifier (Windows)");
    have = sp_unity_id_compute(id, b, sizeof b, s, sizeof s, o, sizeof o);
    sp_log(SP_LOG_INFO, "  Win32_BaseBoard.SerialNumber       = \"%s\"", b);
    sp_log(SP_LOG_INFO, "  Win32_BIOS.SerialNumber            = \"%s\"", s);
    sp_log(SP_LOG_INFO, "  Win32_OperatingSystem.SerialNumber = \"%s\"", o);
    if (have)
        sp_log(SP_LOG_OK, "  SHA1(board+bios+os)                = %s", id);
    else
        sp_log(SP_LOG_ERR, "  WMI serials unreadable - cannot compute the Unity id");

    have_base = sp_unity_baseline_read(base);
    if (have_base) {
        sp_log(SP_LOG_INFO, "  baseline recorded before apply     = %s", base);
        if (have)
            sp_log(_stricmp(id, base) ? SP_LOG_OK : SP_LOG_WARN,
                   "  verdict                            = %s",
                   _stricmp(id, base) ? "CHANGED from the pre-apply id"
                                      : "STILL THE PRE-APPLY ID");
    } else {
        sp_log(SP_LOG_WARN,
               "  baseline                           = not recorded (no apply yet)");
    }

    if (sentry_event_ids(dev, uid)) {
        if (dev[0]) {
            sp_log(have && !_stricmp(dev, id) ? SP_LOG_WARN : SP_LOG_INFO,
                   "  Sentry device_unique_identifier    = %s%s", dev,
                   have && !_stricmp(dev, id) ? " (matches WMI)" : "");
        }
        if (uid[0])
            sp_log(SP_LOG_INFO,
                   "  Sentry game.uid                    = %s (account-bound, not hardware)",
                   uid);
    } else {
        sp_log(SP_LOG_INFO,
               "  Sentry device_unique_identifier    = none (no queued event on disk)");
    }
}
