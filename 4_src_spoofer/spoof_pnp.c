/* spoof_pnp.c - storage bus-reported description.
 *
 * The disk vector rewrites FriendlyName/DeviceDesc/Model, but the bus-reported
 * description is a separate DEVPROPKEY stored under the device instance's
 * Properties key.  EAC can read it through SetupDiGetDeviceProperty and compare
 * it with the IOCTL descriptor, so a surviving real model is the same tamper
 * signal as a surviving serial.
 *
 * The property store is ACL-protected (SYSTEM full, Administrators read); the
 * registry helpers retry with SeBackupPrivilege/SeRestorePrivilege.  The value
 * is a same-size UTF-16 string and is journaled as a REG_BINARY blob, so
 * restore is exact.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <wchar.h>

#define SCSI_ENUM_KEY "SYSTEM\\CurrentControlSet\\Enum\\SCSI"
#define PNP_PROP_GUID "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}"
#define PNP_PROP_PID  "0004"
#define PNP_PROP_TYPE 0x00000012u   /* DEVPROP_TYPE_STRING */
#define PNP_MAX_ITEMS 32

typedef struct {
    char path[512];
    unsigned char* oldv;
    DWORD oldlen;
    unsigned char* newv;
    DWORD newlen;
} PNP_ITEM;

static const char* find_ci(const char* hay, const char* needle) {
    size_t n = strlen(needle);
    const char* p;
    if (!n) return NULL;
    for (p = hay; *p; ++p)
        if (_strnicmp(p, needle, n) == 0) return p;
    return NULL;
}

/* The vendor key tokenizes the model: spaces become underscores, some
 * punctuation is dropped and the token may be truncated.  A prefix match on
 * the Prod_ part is the reliable test (same rule as spoof_disk.c). */
static int prod_matches(const char* vendor_key, const char* model) {
    const char* p = find_ci(vendor_key, "Prod_");
    char norm[256];
    size_t i;
    if (!p || !model || !model[0]) return 0;
    p += 5;
    /* Same rule as spoof_disk.c: spaces become underscores, hyphens stay, and
     * the key token may be truncated, so compare its whole length as a prefix. */
    for (i = 0; model[i] && i + 1 < sizeof norm; ++i)
        norm[i] = model[i] == ' ' ? '_' : model[i];
    norm[i] = 0;
    return p[0] && _strnicmp(p, norm, strlen(p)) == 0;
}

static void to_wide(const char* src, wchar_t* out, size_t cap) {
    size_t i;
    for (i = 0; src[i] && i + 1 < cap; ++i)
        out[i] = (wchar_t)(unsigned char)src[i];
    out[i] = 0;
}

/* Offset of the UTF-16 text inside the property blob.  The common layout is a
 * 4-byte DEVPROP type followed by the string.  Some stores insert a flags word
 * before the type (type at +4) or after it (text at +8); accept both so a
 * layout change does not silently turn the vector into a no-op. */
static DWORD pnp_text_off(const unsigned char* blob, DWORD len) {
    DWORD t0, t4;
    if (!blob || len < 6) return 0;
    t0 = (DWORD)blob[0] | ((DWORD)blob[1] << 8) |
         ((DWORD)blob[2] << 16) | ((DWORD)blob[3] << 24);
    if (t0 == PNP_PROP_TYPE) return 4;
    if (len >= 8) {
        t4 = (DWORD)blob[4] | ((DWORD)blob[5] << 8) |
             ((DWORD)blob[6] << 16) | ((DWORD)blob[7] << 24);
        if (t4 == PNP_PROP_TYPE) return 8;
    }
    return 0;
}

/* Replace the first occurrence of oldm inside the UTF-16 payload with newm.
 * Both models are the same byte length, so the value keeps its size.
 *
 * The search starts at the text offset and scans every wchar; the type/flags
 * words cannot contain the ASCII model, and the extra zero wchar of a flags
 * word never matches a non-empty model. */
static int replace_model(unsigned char* blob, DWORD len, const char* oldm,
                         const char* newm) {
    wchar_t wold[128], wnew[128];
    unsigned char* pay;
    DWORD off;
    size_t chars, i, n;
    if (!blob || len < 6) return 0;
    off = pnp_text_off(blob, len);
    if (!off) return 0;
    pay = blob + off;
    chars = (len - off) / 2;
    to_wide(oldm, wold, sizeof wold / sizeof wold[0]);
    to_wide(newm, wnew, sizeof wnew / sizeof wnew[0]);
    n = wcslen(wold);
    if (!n || wcslen(wnew) != n || n > chars) return 0;
    for (i = 0; i + n <= chars; ++i) {
        if (_wcsnicmp((wchar_t*)pay + i, wold, n) == 0) {
            memcpy((wchar_t*)pay + i, wnew, n * sizeof(wchar_t));
            return 1;
        }
    }
    return 0;
}

/* Extract the current UTF-16 text (ASCII subset) from a property blob.  Used
 * when the disk plan was built from a real IOCTL descriptor but the bus
 * description still carries a previous fake model: replacing the current
 * string works as long as the new model has the same length. */
static int pnp_current_text(const unsigned char* blob, DWORD len, char* out,
                            size_t cap) {
    DWORD off = pnp_text_off(blob, len);
    DWORD chars, i, start = 0;
    if (!off || !out || !cap) return 0;
    chars = (len - off) / 2;
    /* A layout with a flags word after the type starts with zero wchars. */
    while (start < chars && ((wchar_t*)(blob + off))[start] == 0) ++start;
    for (i = start; i < chars && i - start + 1 < cap; ++i) {
        wchar_t wc = ((wchar_t*)(blob + off))[i];
        if (!wc) break;
        if (wc < 32 || wc > 126) return 0;
        out[i - start] = (char)wc;
    }
    out[i - start] = 0;
    return i > start;
}

static void item_free(PNP_ITEM* it) {
    free(it->oldv);
    free(it->newv);
    memset(it, 0, sizeof *it);
}

/* Collect every bus-reported string that still carries the old model.  The
 * scan and the write are separated so the journal can be committed before the
 * first ACL-protected value is touched.
 *
 * `matched` counts vendor keys whose Prod_ token names the disk, even when the
 * property value itself cannot be read.  `unreadable` and `no_text` let the
 * caller distinguish an ACL problem and a stale cache from a genuine absence;
 * without that split an unelevated dry run reports the same "no match" as a
 * machine whose bus description is already consistent. */
static unsigned collect_items(const SP_DISK_ID* oldid, const SP_DISK_ID* newid,
                              PNP_ITEM* items, unsigned cap,
                              unsigned* matched, unsigned* unreadable,
                              unsigned* no_text) {
    char** vendors = NULL;
    unsigned vc = 0, vi, count = 0;
    if (!oldid->model[0] || !strcmp(oldid->model, newid->model)) return 0;
    if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) return 0;
    for (vi = 0; vi < vc && count < cap; ++vi) {
        char** inst = NULL;
        unsigned ic = 0, ii;
        char vpath[512];
        if (!prod_matches(vendors[vi], oldid->model)) continue;
        if (matched) ++*matched;
        _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s", SCSI_ENUM_KEY,
                    vendors[vi]);
        if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
        for (ii = 0; ii < ic && count < cap; ++ii) {
            char path[512];
            DWORD type = 0, len = 0;
            unsigned char* raw = NULL;
            unsigned char* neu;
            _snprintf_s(path, sizeof path, _TRUNCATE,
                        "%s\\%s\\Properties\\%s\\%s", vpath, inst[ii],
                        PNP_PROP_GUID, PNP_PROP_PID);
            if (!sp_reg_get(path, "", &type, &raw, &len) || type != REG_BINARY ||
                !raw || len < 8) {
                if (unreadable) ++*unreadable;
                free(raw);
                continue;
            }
            neu = (unsigned char*)malloc(len);
            if (!neu) {
                if (unreadable) ++*unreadable;
                free(raw);
                continue;
            }
            memcpy(neu, raw, len);
            if (!replace_model(neu, len, oldid->model, newid->model)) {
                char cur[160];
                int done = 0;
                /* The bus description can already carry an earlier fake model
                 * while the plan was rebuilt from the real IOCTL descriptor.
                 * Replace that current string when it has the same length as
                 * the new model; the vendor key still names the device. */
                if (pnp_current_text(raw, len, cur, sizeof cur) &&
                    strlen(cur) == strlen(newid->model) &&
                    _stricmp(cur, newid->model) != 0)
                    done = replace_model(neu, len, cur, newid->model);
                if (!done) {
                    if (no_text) ++*no_text;
                    free(raw);
                    free(neu);
                    continue;
                }
            }
            _snprintf_s(items[count].path, sizeof items[count].path, _TRUNCATE,
                        "%s", path);
            items[count].oldv = raw;
            items[count].oldlen = len;
            items[count].newv = neu;
            items[count].newlen = len;
            ++count;
        }
        sp_reg_free_list(inst, ic);
    }
    sp_reg_free_list(vendors, vc);
    return count;
}

int sp_pnp_apply(SP_CTX* c, int restore) {
    unsigned i;

    if (restore) {
        unsigned drift = 0;
        int r = sp_journal_revert(JV_PNP, c->force, &drift);
        if (r == -1) {
            sp_log(SP_LOG_WARN, "pnp: no journal to restore");
            return 0;
        }
        if (r == -2) {
            sp_log(SP_LOG_ERR,
                   "pnp: at least one bus description could not be restored; "
                   "journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "pnp: %u value(s) drifted; journal kept (use --force to "
                   "settle)", drift);
            return 0;
        }
        sp_log(SP_LOG_OK, "pnp: restored %d bus description(s)", r);
        return 1;
    }

    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "pnp: run this from an elevated prompt");
        return 0;
    }
    if (!c->disk.count) {
        sp_log(SP_LOG_ERR,
               "pnp: the disk plan is empty; select --disk together with --pnp");
        return 0;
    }

    {
        PNP_ITEM items[PNP_MAX_ITEMS];
        unsigned count = 0, matched = 0, unreadable = 0, no_text = 0;
        memset(items, 0, sizeof items);
        for (i = 0; i < c->disk.count && count < PNP_MAX_ITEMS; ++i)
            count += collect_items(&c->disk.rule[i].oldid,
                                   &c->disk.rule[i].newid,
                                   items + count, PNP_MAX_ITEMS - count,
                                   &matched, &unreadable, &no_text);
        if (!count) {
            if (unreadable) {
                sp_log(SP_LOG_WARN,
                       "pnp: %u bus-reported description(s) matched the disk "
                       "model but could not be read - run elevated", unreadable);
            } else if (matched && no_text) {
                sp_log(SP_LOG_WARN,
                       "pnp: %u bus-reported description(s) matched the disk "
                       "model but do not contain that string; already rewritten "
                       "or a different property layout", no_text);
            } else {
                sp_log(SP_LOG_WARN,
                       "pnp: no bus-reported description matched the disk model; "
                       "nothing changed");
                for (i = 0; i < c->disk.count && i < 8; ++i)
                    sp_log(SP_LOG_INFO, "pnp: disk plan model \"%s\" -> \"%s\"",
                           c->disk.rule[i].oldid.model,
                           c->disk.rule[i].newid.model);
                {
                    char** vendors = NULL;
                    unsigned vc = 0, vi;
                    if (sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) {
                        for (vi = 0; vi < vc && vi < 8; ++vi)
                            sp_log(SP_LOG_INFO, "pnp: Enum\\SCSI\\%s",
                                   vendors[vi]);
                        sp_reg_free_list(vendors, vc);
                    }
                }
                sp_log(SP_LOG_INFO,
                       "pnp: a resident kernel hook can hide the real model - "
                       "reboot before retrying");
            }
            return 1;
        }
        if (unreadable)
            sp_log(SP_LOG_WARN,
                   "pnp: %u other bus description(s) could not be read",
                   unreadable);
        for (i = 0; i < count; ++i)
            sp_log(SP_LOG_INFO, "pnp: %s", items[i].path);
        if (c->dry_run) {
            for (i = 0; i < count; ++i) item_free(&items[i]);
            return 1;
        }
        {
            sp_journal* j = sp_journal_begin(JV_PNP);
            unsigned written = 0, failed = 0;
            if (!j) {
                sp_log(SP_LOG_ERR, "pnp: journal alloc failed");
                for (i = 0; i < count; ++i) item_free(&items[i]);
                return 0;
            }
            for (i = 0; i < count; ++i) {
                if (!sp_journal_reg(j, items[i].path, "", REG_BINARY,
                                    items[i].oldv, items[i].oldlen, 0,
                                    items[i].newv, items[i].newlen)) {
                    sp_journal_abort(j);
                    sp_log(SP_LOG_ERR, "pnp: journal write failed");
                    for (i = 0; i < count; ++i) item_free(&items[i]);
                    return 0;
                }
            }
            if (!sp_journal_commit(j)) {
                sp_journal_abort(j);
                sp_log(SP_LOG_ERR, "pnp: journal commit failed");
                for (i = 0; i < count; ++i) item_free(&items[i]);
                return 0;
            }
            for (i = 0; i < count; ++i) {
                if (sp_reg_set(items[i].path, "", REG_BINARY, items[i].newv,
                               items[i].newlen))
                    ++written;
                else {
                    sp_log(SP_LOG_ERR, "pnp: write failed: %s", items[i].path);
                    ++failed;
                }
            }
            for (i = 0; i < count; ++i) item_free(&items[i]);
            if (failed) {
                unsigned drift = 0;
                (void)sp_journal_revert(JV_PNP, 1, &drift);
                sp_log(SP_LOG_ERR,
                       "pnp: %u of %u bus description(s) could not be written; "
                       "journal settled", failed, count);
                return 0;
            }
            sp_log(SP_LOG_OK,
                   "pnp: %u bus-reported description(s) now match the disk "
                   "model", written);
        }
    }
    return 1;
}

int sp_pnp_verify(SP_CTX* c) {
    unsigned spoofed = 0, original = 0, changed = 0;
    int total;
    (void)c;
    if (!sp_journal_exists(JV_PNP)) {
        sp_log(SP_LOG_INFO, "pnp: no journal (not applied)");
        return 0;
    }
    total = sp_journal_verify(JV_PNP, &spoofed, &original, &changed);
    sp_log((spoofed && !original && !changed) ? SP_LOG_OK : SP_LOG_WARN,
           "pnp: SPOOFED=%u ORIGINAL=%u CHANGED=%u (records=%d)", spoofed,
           original, changed, total);
    return (int)(original + changed);
}

int sp_pnp_residual_report(void) {
    char** vendors = NULL;
    unsigned vc = 0, vi, shown = 0;
    if (sp_journal_exists(JV_PNP)) {
        sp_log(SP_LOG_INFO,
               "pnp: journal active - bus descriptions are rewritten");
        return 1;
    }
    if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) return 1;
    for (vi = 0; vi < vc && shown < 4; ++vi) {
        char** inst = NULL;
        unsigned ic = 0, ii;
        char vpath[512];
        _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s", SCSI_ENUM_KEY,
                    vendors[vi]);
        if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
        for (ii = 0; ii < ic && shown < 4; ++ii) {
            char path[512];
            DWORD type = 0, len = 0;
            unsigned char* raw = NULL;
            _snprintf_s(path, sizeof path, _TRUNCATE,
                        "%s\\%s\\Properties\\%s\\%s", vpath, inst[ii],
                        PNP_PROP_GUID, PNP_PROP_PID);
            if (sp_reg_get(path, "", &type, &raw, &len) && type == REG_BINARY &&
                raw && len >= 6) {
                char text[256];
                DWORD off = pnp_text_off(raw, len);
                DWORD chars = off ? (len - off) / 2 : 0, k;
                for (k = 0; k < chars && k + 1 < sizeof text; ++k) {
                    wchar_t wc = ((wchar_t*)(raw + off))[k];
                    text[k] = (wc >= 32 && wc < 127) ? (char)wc : '?';
                }
                text[k] = 0;
                sp_log(SP_LOG_INFO, "pnp: %s reports \"%s\"", inst[ii], text);
                ++shown;
            }
            free(raw);
        }
        sp_reg_free_list(inst, ic);
    }
    sp_reg_free_list(vendors, vc);
    if (!shown)
        sp_log(SP_LOG_INFO,
               "pnp: bus-reported values unreadable without elevation");
    return 1;
}

/* Offline check for the property blob layout.  The registry stores the value
 * as DEVPROP_TYPE_STRING (0x12) followed by the UTF-16 text; some builds add a
 * flags word after the type.  The search starts at +4 and scans every wchar,
 * so both layouts rewrite the same model and a wrong type is rejected. */
int sp_pnp_selftest(void) {
    static const wchar_t oldm[] = L"TOSHIBA-TR200";
    static const wchar_t newm[] = L"TOSHIBA-TR128";
    unsigned char a[4 + sizeof oldm], b[8 + sizeof oldm], c[4 + sizeof oldm];
    unsigned char d[8 + sizeof oldm];
    int fails = 0;

    memset(a, 0, sizeof a);
    a[0] = 0x12;                       /* DEVPROP_TYPE_STRING */
    memcpy(a + 4, oldm, sizeof oldm);
    if (!replace_model(a, sizeof a, "TOSHIBA-TR200", "TOSHIBA-TR128") ||
        _wcsicmp((wchar_t*)(a + 4), newm) != 0) {
        sp_log(SP_LOG_ERR, "pnp selftest: 4-byte header FAIL");
        ++fails;
    }

    memset(b, 0, sizeof b);
    b[0] = 0x12;
    memcpy(b + 8, oldm, sizeof oldm);  /* type + flags word */
    if (!replace_model(b, sizeof b, "TOSHIBA-TR200", "TOSHIBA-TR128") ||
        _wcsicmp((wchar_t*)(b + 8), newm) != 0) {
        sp_log(SP_LOG_ERR, "pnp selftest: 8-byte header FAIL");
        ++fails;
    }
    {
        char cur[64];
        if (!pnp_current_text(b, sizeof b, cur, sizeof cur) ||
            _stricmp(cur, "TOSHIBA-TR128") != 0) {
            sp_log(SP_LOG_ERR, "pnp selftest: flags text FAIL");
            ++fails;
        }
    }

    memset(c, 0, sizeof c);
    c[0] = 0x13;                       /* wrong DEVPROP type */
    memcpy(c + 4, oldm, sizeof oldm);
    if (replace_model(c, sizeof c, "TOSHIBA-TR200", "TOSHIBA-TR128")) {
        sp_log(SP_LOG_ERR, "pnp selftest: wrong type accepted FAIL");
        ++fails;
    }

    memset(d, 0, sizeof d);
    d[4] = 0x12;                       /* flags word then DEVPROP type */
    memcpy(d + 8, oldm, sizeof oldm);
    if (!replace_model(d, sizeof d, "TOSHIBA-TR200", "TOSHIBA-TR128") ||
        _wcsicmp((wchar_t*)(d + 8), newm) != 0) {
        sp_log(SP_LOG_ERR, "pnp selftest: type-after-flags FAIL");
        ++fails;
    }

    {
        char cur[64];
        if (!pnp_current_text(d, sizeof d, cur, sizeof cur) ||
            _stricmp(cur, "TOSHIBA-TR128") != 0) {
            sp_log(SP_LOG_ERR, "pnp selftest: current text FAIL");
            ++fails;
        }
    }

    if (!fails) sp_log(SP_LOG_OK, "pnp selftest: property blob layout ok");
    return fails == 0;
}
