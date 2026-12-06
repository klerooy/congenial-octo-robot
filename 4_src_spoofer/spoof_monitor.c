/* spoof_monitor.c - monitor identity vector.
 *
 * The EDID blocks under Enum\DISPLAY\...\Device Parameters are what the monitor
 * class driver and WmiMonitorID expose.  Each block is replaced by a valid
 * version-1 EDID: new manufacturer id, product code, serial, week/year, and
 * serial/name strings in the descriptor blocks, with the checksum recomputed.
 * EDID_OVERRIDE and the volatile EDID value are both written and journaled as
 * registry records, so restore deletes the override again when it did not exist
 * before.  The device is restarted so the port re-reads them.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <setupapi.h>
#include <devguid.h>

#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "uuid.lib")

#define ENUM_DISPLAY "SYSTEM\\CurrentControlSet\\Enum\\DISPLAY"

static void edid_checksum(unsigned char* e) {
    unsigned sum = 0, i;
    for (i = 0; i < 127; ++i) sum += e[i];
    e[127] = (unsigned char)((256 - (sum & 0xFF)) & 0xFF);
}

static void put_ascii(unsigned char* dst, unsigned n, const char* src) {
    unsigned i, len = (unsigned)strlen(src);
    for (i = 0; i < n; ++i) dst[i] = i < len ? (unsigned char)src[i] : ' ';
}

static void mutate_edid(const unsigned char* in, unsigned len, unsigned char* out) {
    unsigned seed, i;
    char serial[14], name[14];
    static const char* names[] = { "RR 27\"", "RR 24\"", "RR 32\"", "RR 34\"" };

    memcpy(out, in, len);
    if (len < 128) return;
    /* The EDID of a given panel is stable, so key the fake descriptors on it:
     * re-apply produces the same manufacturer/serial/name. */
    sp_id_reset_bytes(in, len < 32 ? len : 32);

    /* Manufacturer id: three letters packed 5 bits each, big endian. */
    {
        unsigned a = 1 + (sp_id32() % 26);
        unsigned b = 1 + (sp_id32() % 26);
        unsigned c = 1 + (sp_id32() % 26);
        unsigned id = (a << 10) | (b << 5) | c;
        out[8] = (unsigned char)(id >> 8);
        out[9] = (unsigned char)(id & 0xFF);
    }
    seed = sp_id32();
    out[10] = (unsigned char)seed; out[11] = (unsigned char)(seed >> 8);
    out[12] = (unsigned char)(seed >> 16); out[13] = (unsigned char)(seed >> 24);
    out[14] = (unsigned char)(seed >> 8); out[15] = (unsigned char)(seed >> 24);
    out[16] = (unsigned char)(1 + (seed % 52));         /* week          */
    out[17] = (unsigned char)(30 + (seed % 6));         /* year - 1990   */

    sp_rand_alnum(serial, sizeof serial, 8);
    strcpy_s(name, sizeof name, names[sp_id32() % 4]);

    for (i = 54; i + 18 <= 126; i += 18) {
        if (out[i] == 0 && out[i + 1] == 0 && out[i + 2] == 0 &&
            out[i + 3] == 0xFF && out[i + 4] == 0) {
            put_ascii(out + i + 5, 13, serial);
        } else if (out[i] == 0 && out[i + 1] == 0 && out[i + 2] == 0 &&
                   out[i + 3] == 0xFC && out[i + 4] == 0) {
            put_ascii(out + i + 5, 13, name);
        }
    }
    edid_checksum(out);
}

static int read_value(const char* dpath, const char* name,
                      unsigned char** out, DWORD* len) {
    DWORD type = 0;
    *out = NULL; *len = 0;
    if (sp_reg_get(dpath, name, &type, out, len) && type == REG_BINARY &&
        *len >= 128)
        return 1;
    free(*out);
    *out = NULL; *len = 0;
    return 0;
}

int sp_monitor_apply(SP_CTX* c, int restore) {
    char** vendors = NULL;
    unsigned vcount = 0, vi, done = 0;
    sp_journal* j;

    if (restore) {
        unsigned drift = 0;
        int n = sp_journal_revert(JV_MONITOR, c->force, &drift);
        if (n == -1) { sp_log(SP_LOG_WARN, "monitor: no journal to restore"); return 0; }
        if (n == -2) {
            sp_log(SP_LOG_ERR,
                   "monitor: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "monitor: %u value(s) drifted; journal kept (use --force)",
                   drift);
            return 0;
        }
        sp_restart_device(&GUID_DEVCLASS_MONITOR, NULL, 3000);
        sp_journal_remove(JV_MONITOR);
        sp_log(SP_LOG_OK, "monitor: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    if (!sp_reg_enum_subkeys(ENUM_DISPLAY, &vendors, &vcount) || !vcount) {
        sp_log(SP_LOG_ERR, "monitor: no monitors in Enum\\DISPLAY");
        return 0;
    }
    j = sp_journal_begin(JV_MONITOR);
    if (!j) { sp_reg_free_list(vendors, vcount); return 0; }

    for (vi = 0; vi < vcount; ++vi) {
        char** insts = NULL;
        unsigned icount = 0, ii;
        char vpath[512];
        _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s", ENUM_DISPLAY, vendors[vi]);
        if (!sp_reg_enum_subkeys(vpath, &insts, &icount)) continue;
        for (ii = 0; ii < icount; ++ii) {
            char ipath[512], dpath[600], instance[512];
            unsigned char *ov = NULL, *ed = NULL, *base, *neu;
            DWORD ovlen = 0, edlen = 0, baselen;
            _snprintf_s(ipath, sizeof ipath, _TRUNCATE, "%s\\%s", vpath, insts[ii]);
            _snprintf_s(dpath, sizeof dpath, _TRUNCATE, "%s\\Device Parameters", ipath);
            read_value(dpath, "EDID_OVERRIDE", &ov, &ovlen);
            read_value(dpath, "EDID", &ed, &edlen);
            base = ov ? ov : ed;
            baselen = ov ? ovlen : edlen;
            if (!base) { free(ov); free(ed); continue; }
            neu = (unsigned char*)malloc(baselen);
            if (!neu) { free(ov); free(ed); continue; }
            mutate_edid(base, baselen, neu);

            if (c->dry_run) {
                sp_log(SP_LOG_INFO, "monitor %s\\%s: EDID would be replaced",
                       vendors[vi], insts[ii]);
                free(ov); free(ed); free(neu);
                continue;
            }

            if (sp_reg_set(dpath, "EDID_OVERRIDE", REG_BINARY, neu, baselen)) {
                sp_journal_reg(j, dpath, "EDID_OVERRIDE", REG_BINARY,
                               ov, ovlen, ov == NULL, neu, baselen);
                _snprintf_s(instance, sizeof instance, _TRUNCATE, "DISPLAY\\%s\\%s",
                            vendors[vi], insts[ii]);
                sp_restart_device(&GUID_DEVCLASS_MONITOR, instance, 2500);
                /* EDID is the class driver's cache and is rewritten from the
                 * panel on start; write it after the restart so registry
                 * readers (and WmiMonitorID on builds that read it) see the
                 * override too.  The override remains the boot-time source. */
                if (sp_reg_set(dpath, "EDID", REG_BINARY, neu, baselen))
                    sp_journal_reg(j, dpath, "EDID", REG_BINARY,
                                   ed, edlen, ed == NULL, neu, baselen);
                ++done;
            } else {
                sp_log(SP_LOG_WARN, "monitor %s\\%s: write failed (%lu)",
                       vendors[vi], insts[ii], GetLastError());
            }
            free(ov); free(ed); free(neu);
        }
        sp_reg_free_list(insts, icount);
    }
    sp_reg_free_list(vendors, vcount);

    if (!done) {
        sp_journal_abort(j);
        if (!c->dry_run) sp_log(SP_LOG_WARN, "monitor: nothing to patch");
        return c->dry_run ? 1 : 0;
    }
    if (!c->dry_run && !sp_journal_commit(j)) {
        sp_journal_abort(j);
        return 0;
    }
    sp_log(SP_LOG_OK, "monitor: %u EDID block(s) replaced", done);
    return 1;
}

int sp_monitor_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_MONITOR);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "monitor: no journal to verify"); return 0; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livelen == newlen && memcmp(live, newv, newlen) == 0) ++spoofed;
        else if (!absent && livelen == oldlen && memcmp(live, oldv, oldlen) == 0)
            ++original;
        else ++changed;
        free(live);
    }
    sp_journal_close(j);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "monitor: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}
