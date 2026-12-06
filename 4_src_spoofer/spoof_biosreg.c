/* spoof_biosreg.c - HKLM\HARDWARE\DESCRIPTION\System\BIOS mirror.
 *
 * The kernel keeps a parsed copy of SMBIOS in this volatile key, and several
 * consumers (WMI providers, setup tools, anti-cheat services) read it directly
 * Driverless mode: this vector copies the strings
 * from the patched mssmbios cache into the mirror, so the two registry views
 * cannot disagree.  Values that already match are left alone and no journal
 * entry is created.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define BIOS_KEY "HARDWARE\\DESCRIPTION\\System\\BIOS"
#define SYS_KEY  "HARDWARE\\DESCRIPTION\\System"

typedef struct {
    const char* value;
    const char* src;
} BIOS_MAP;

static void fill_map(const SP_FW_ID* id, BIOS_MAP map[11]) {
    map[0].value  = "BIOSVendor";           map[0].src  = id->bios_vendor;
    map[1].value  = "BIOSVersion";          map[1].src  = id->bios_version;
    map[2].value  = "BIOSReleaseDate";      map[2].src  = id->bios_date;
    map[3].value  = "SystemManufacturer";   map[3].src  = id->sys_manufacturer;
    map[4].value  = "SystemProductName";    map[4].src  = id->sys_product;
    map[5].value  = "SystemVersion";        map[5].src  = id->sys_version;
    map[6].value  = "SystemSKU";            map[6].src  = id->sys_sku;
    map[7].value  = "SystemFamily";         map[7].src  = id->sys_family;
    map[8].value  = "BaseBoardManufacturer"; map[8].src = id->board_manufacturer;
    map[9].value  = "BaseBoardProduct";     map[9].src  = id->board_product;
    map[10].value = "BaseBoardVersion";     map[10].src = id->board_version;
}

static int journal_set(sp_journal* j, const char* name, const char* value) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    int had = sp_reg_get(BIOS_KEY, name, &oldtype, &old, &oldlen);
    int ok;
    if (!sp_reg_set_str(BIOS_KEY, name, value)) { free(old); return 0; }
    ok = sp_journal_reg(j, BIOS_KEY, name, REG_SZ, old, oldlen, !had, value,
                        (DWORD)strlen(value) + 1);
    free(old);
    return ok;
}

/* Win32_BIOS.Name/Caption/Description/SoftwareElementID and the BIOSVersion
 * array are built from the volatile SystemBiosVersion multi-string under
 * HARDWARE\DESCRIPTION\System, not from the \BIOS mirror.  Windows writes that
 * value from the boot-time SMBIOS table and never refreshes it, so without
 * this edit WMI keeps reporting the original BIOS version after every other
 * view is spoofed (a direct registry-vs-hardware mismatch). */
static int sync_system_bios_version(sp_journal* j, const char* old_version,
                                    const char* new_version, int dry_run,
                                    unsigned* changed) {
    DWORD type = 0, len = 0;
    unsigned char* raw = NULL;
    unsigned char* out;
    DWORD offs[32], i, target = 0, outlen;
    unsigned n = 0, k;
    size_t item_len, new_len;
    int found = 0, fallback = 0;

    if (!old_version[0] || !new_version[0]) return 1;
    if (!sp_reg_get(SYS_KEY, "SystemBiosVersion", &type, &raw, &len) ||
        type != REG_MULTI_SZ || len < 2 || !raw) {
        free(raw);
        return 1;
    }

    for (i = 0; i < len && raw[i] && n < 32; ) {
        size_t l = 0;
        while (i + l < len && raw[i + l]) ++l;
        offs[n++] = i;
        i += (DWORD)l + 1;
    }
    for (k = 0; k < n; ++k) {
        if (strcmp((char*)raw + offs[k], old_version) == 0) {
            target = offs[k];
            found = 1;
            break;
        }
    }
    if (!found) {
        for (k = 0; k < n; ++k)
            if (strcmp((char*)raw + offs[k], new_version) == 0) {
                free(raw);
                return 1;
            }
        /* An earlier apply without a journal can leave \BIOS already spoofed
         * while this cache still carries the original.  The middle entry is
         * the BIOS version on the AMI layouts this tool targets. */
        if (n >= 2) {
            target = offs[1];
            fallback = 1;
        } else {
            free(raw);
            return 1;
        }
    }
    item_len = strlen((char*)raw + target);
    new_len = strlen(new_version);
    if (item_len == new_len && memcmp(raw + target, new_version, new_len) == 0) {
        free(raw);
        return 1;
    }

    outlen = (DWORD)(len - item_len + new_len);
    out = (unsigned char*)malloc(outlen);
    if (!out) { free(raw); return 0; }
    memcpy(out, raw, target);
    memcpy(out + target, new_version, new_len);
    memcpy(out + target + new_len, raw + target + item_len,
           len - target - item_len);

    if (dry_run) {
        sp_log(SP_LOG_INFO, "bios-registry: SystemBiosVersion[%s] \"%s\" -> \"%s\"",
               fallback ? "fallback" : "BIOSVersion",
               (char*)raw + target, new_version);
    } else {
        if (!sp_reg_set(SYS_KEY, "SystemBiosVersion", REG_MULTI_SZ, out, outlen)) {
            sp_log(SP_LOG_WARN, "bios-registry: SystemBiosVersion write failed");
            free(out); free(raw);
            return 0;
        }
        if (!sp_journal_reg(j, SYS_KEY, "SystemBiosVersion", REG_MULTI_SZ,
                            raw, len, 0, out, outlen)) {
            sp_log(SP_LOG_ERR, "bios-registry: SystemBiosVersion journal failed");
            free(out); free(raw);
            return 0;
        }
        sp_log(SP_LOG_OK, "bios-registry: SystemBiosVersion -> \"%s\"", new_version);
        ++*changed;
    }
    free(out); free(raw);
    return 1;
}

int sp_biosreg_apply(SP_CTX* c, int restore) {
    SP_FW_ID id;
    sp_journal* j;
    unsigned i, done = 0, same = 0;
    BIOS_MAP map[11];
    char live_bios[256] = "";

    if (restore) {
        unsigned drift = 0;
        int n = sp_journal_revert(JV_BIOSREG, c->force, &drift);
        if (n == -1) { sp_log(SP_LOG_WARN, "bios-registry: no journal"); return 0; }
        if (n == -2) {
            sp_log(SP_LOG_ERR,
                   "bios-registry: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "bios-registry: %u value(s) drifted; journal kept (use --force)",
                   drift);
            return 0;
        }
        sp_journal_remove(JV_BIOSREG);
        sp_log(SP_LOG_OK, "bios-registry: restored, drift=%u", drift);
        return 1;
    }

    if (!sp_smbios_read_id(&id)) {
        sp_log(SP_LOG_ERR, "bios-registry: SMBIOS table unreadable");
        return 0;
    }
    if (!sp_reg_get_str(BIOS_KEY, "BIOSVersion", live_bios, sizeof live_bios))
        live_bios[0] = 0;
    if (!live_bios[0])
        sp_log(SP_LOG_WARN,
               "bios-registry: live BIOSVersion unreadable; SystemBiosVersion "
               "cannot be matched");

    map[0].value  = "BIOSVendor";           map[0].src  = id.bios_vendor;
    map[1].value  = "BIOSVersion";          map[1].src  = id.bios_version;
    map[2].value  = "BIOSReleaseDate";      map[2].src  = id.bios_date;
    map[3].value  = "SystemManufacturer";   map[3].src  = id.sys_manufacturer;
    map[4].value  = "SystemProductName";    map[4].src  = id.sys_product;
    map[5].value  = "SystemVersion";        map[5].src  = id.sys_version;
    map[6].value  = "SystemSKU";            map[6].src  = id.sys_sku;
    map[7].value  = "SystemFamily";         map[7].src  = id.sys_family;
    map[8].value  = "BaseBoardManufacturer"; map[8].src = id.board_manufacturer;
    map[9].value  = "BaseBoardProduct";     map[9].src  = id.board_product;
    map[10].value = "BaseBoardVersion";     map[10].src = id.board_version;

    /* A dry run must not need write access to ProgramData. */
    if (c->dry_run) {
        for (i = 0; i < sizeof map / sizeof map[0]; ++i) {
            char live[256] = "";
            if (!map[i].src[0]) continue;
            if (!sp_reg_get_str(BIOS_KEY, map[i].value, live, sizeof live))
                continue;
            if (strcmp(live, map[i].src) == 0) continue;
            sp_log(SP_LOG_INFO, "bios-registry: %s \"%s\" -> \"%s\"",
                   map[i].value, live, map[i].src);
        }
        {
            unsigned changed = 0;
            if (!sync_system_bios_version(NULL, live_bios, id.bios_version, 1,
                                          &changed))
                return 0;
        }
        return 1;
    }

    j = sp_journal_begin(JV_BIOSREG);
    if (!j) return 0;

    for (i = 0; i < sizeof map / sizeof map[0]; ++i) {
        char live[256] = "";
        if (!map[i].src[0]) continue;
        if (!sp_reg_get_str(BIOS_KEY, map[i].value, live, sizeof live)) continue;
        if (strcmp(live, map[i].src) == 0) { ++same; continue; }
        if (journal_set(j, map[i].value, map[i].src)) {
            sp_log(SP_LOG_OK, "bios-registry: %s -> \"%s\"", map[i].value,
                   map[i].src);
            ++done;
        }
    }

    {
        int sync_ok = sync_system_bios_version(j, live_bios, id.bios_version, 0,
                                               &done);
        if (!done) {
            sp_journal_abort(j);
            sp_log(SP_LOG_OK, "bios-registry: already in sync (%u value(s))", same);
            return sync_ok;
        }
        if (!sp_journal_commit(j)) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "bios-registry: journal write failed");
            return 0;
        }
        return sync_ok;
    }
}

int sp_biosreg_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_BIOSREG);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "bios-registry: no journal to verify"); return 0; }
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
        else if (livelen == oldlen && oldlen && memcmp(live, oldv, oldlen) == 0) ++original;
        else ++changed;
        free(live);
    }
    sp_journal_close(j);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "bios-registry: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    return (int)(original + changed);
}

/* Rebuild HKLM\HARDWARE\DESCRIPTION\System\BIOS from the raw firmware table.
 * The mssmbios cache is ignored on purpose: after a spoof it holds the fake
 * identity, and this pass must restore the hardware truth. */
int sp_biosreg_heal(SP_CTX* c) {
    SP_FW_ID id;
    BIOS_MAP map[11];
    unsigned i, done = 0;

    if (!sp_smbios_read_fw_id(&id)) {
        sp_log(SP_LOG_ERR, "heal: raw firmware identity unreadable");
        return 0;
    }
    fill_map(&id, map);
    for (i = 0; i < sizeof map / sizeof map[0]; ++i) {
        char live[256] = "";
        if (!map[i].src[0]) continue;
        if (!sp_reg_get_str(BIOS_KEY, map[i].value, live, sizeof live)) continue;
        if (strcmp(live, map[i].src) == 0) continue;
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "heal: BIOS %s \"%s\" -> \"%s\"",
                   map[i].value, live, map[i].src);
            ++done;
            continue;
        }
        if (sp_reg_set_str(BIOS_KEY, map[i].value, map[i].src)) {
            sp_log(SP_LOG_OK, "heal: BIOS %s -> \"%s\"", map[i].value,
                   map[i].src);
            ++done;
        } else {
            sp_log(SP_LOG_WARN, "heal: BIOS %s write failed (%lu)",
                   map[i].value, GetLastError());
        }
    }
    sp_log(done ? SP_LOG_OK : SP_LOG_INFO,
           "heal: BIOS mirror %s (%u value(s))",
           c->dry_run ? "plan" : "rebuilt from firmware", done);
    return 1;
}

int sp_biosreg_mismatch_report(void) {
    SP_FW_ID id;
    BIOS_MAP map[11];
    unsigned i, bad = 0;

    if (!sp_smbios_read_fw_id(&id)) return 0;
    fill_map(&id, map);
    for (i = 0; i < sizeof map / sizeof map[0]; ++i) {
        char live[256] = "";
        if (!map[i].src[0]) continue;
        if (!sp_reg_get_str(BIOS_KEY, map[i].value, live, sizeof live)) continue;
        if (strcmp(live, map[i].src) != 0) {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH BIOS %s=\"%s\" != firmware \"%s\"",
                   map[i].value, live, map[i].src);
            ++bad;
        }
    }
    return (int)bad;
}
