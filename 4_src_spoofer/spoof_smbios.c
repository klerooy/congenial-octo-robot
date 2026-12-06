/* spoof_smbios.c - firmware (SMBIOS) vector, registry-only.
 *
 * The table is read with GetSystemFirmwareTable('RSMB'), parsed here, and every
 * identifying string is replaced with a same-length value.  Driverless build:
 * the patched blob is written to the mssmbios cache at
 * HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData, and the BIOS
 * mirror vector copies the same strings into HKLM\HARDWARE.  The physical
 * firmware table is not modified; GetSystemFirmwareTable still returns it.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define SMBIOS_RSMB 0x52534D42u   /* 'RSMB' */

typedef struct {
    unsigned char used20, major, minor, dmi;
    uint32_t length;
    unsigned char data[1];
} RAW_SMB;

typedef struct {
    unsigned char type, len;
    uint16_t handle;
} SM_HDR;

static const unsigned char* g_table;
static unsigned g_table_len;

static const unsigned char* next_struct(const unsigned char* p) {
    const unsigned char* end = g_table + g_table_len;
    const unsigned char* s;
    if (p + 4 > end) return NULL;
    s = p + ((const SM_HDR*)p)->len;
    if (s + 2 > end) return NULL;
    while (s + 1 < end) {
        if (s[0] == 0 && s[1] == 0) { s += 2; break; }
        ++s;
    }
    return s <= end ? s : NULL;
}

static const char* string_at(const unsigned char* p, unsigned index) {
    const unsigned char* end = g_table + g_table_len;
    const unsigned char* s;
    unsigned n = 1;
    if (!index) return NULL;
    s = p + ((const SM_HDR*)p)->len;
    if (s >= end) return NULL;
    while (s < end && n < index) {
        while (s < end && *s) ++s;
        if (s >= end) return NULL;
        ++s;
        ++n;
    }
    return s < end ? (const char*)s : NULL;
}

static int add_patch(SP_CTX* c, unsigned offset, const void* old, unsigned len,
                     const void* newb) {
    SP_PATCH* p;
    unsigned i;
    if (!len || len > SP_PATCH_OLD || offset + len > g_table_len) return 0;
    for (i = 0; i < c->smbios_patch_count; ++i)
        if (c->smbios_patch[i].offset == offset) return 0;
    if (c->smbios_patch_count >= SP_MAX_PATCHES) return 0;
    p = &c->smbios_patch[c->smbios_patch_count];
    memset(p, 0, sizeof *p);
    p->offset = offset;
    p->len = len;
    memcpy(p->old, old, len);
    memcpy(p->newb, newb, len);
    if (memcmp(p->old, p->newb, len) == 0) return 0;
    ++c->smbios_patch_count;
    return 1;
}

/* Replace a string field, same byte length.  mode 0 = serial-style mutation,
 * mode 1 = disk model list (used for chassis/product-name strings that look
 * like a model number). */
static void patch_string(SP_CTX* c, const unsigned char* p, unsigned field_off,
                         int mode) {
    char repl[SP_PATCH_NEW];
    const char* src;
    unsigned idx, len;
    if (field_off >= ((const SM_HDR*)p)->len) return;
    idx = p[field_off];
    src = string_at(p, idx);
    if (!src || !src[0]) return;
    len = (unsigned)strlen(src);
    if (!len || len >= sizeof repl) return;
    if (mode == 1)
        sp_mutate_model(src, repl, sizeof repl);
    else if (mode == 2)
        sp_mutate_date(src, repl, sizeof repl);
    else {
        /* Type/offset are part of the key: type 0 and type 2 often both carry
         * the same placeholder, and identical fake serials are themselves a
         * fingerprint no real board has. */
        char tag[32];
        _snprintf_s(tag, sizeof tag, _TRUNCATE, "smbios-%u-%u",
                    ((const SM_HDR*)p)->type, field_off);
        sp_mutate_serial_tag(src, tag, repl, sizeof repl);
    }
    if ((unsigned)strlen(repl) != len) return;
    add_patch(c, (unsigned)(src - (const char*)g_table), src, len, repl);
}

static void patch_uuid(SP_CTX* c, const unsigned char* p) {
    unsigned char b[16];
    if (((const SM_HDR*)p)->len < 0x18) return;
    /* Key on the live UUID so the fake UUID is stable across applies and does
     * not shift when another SMBIOS structure is added or removed. */
    sp_id_reset_bytes(p + 0x08, 16);
    sp_id_bytes(b, sizeof b);
    b[6] = (unsigned char)((b[6] & 0x0F) | 0x40);
    b[8] = (unsigned char)((b[8] & 0x3F) | 0x80);
    add_patch(c, (unsigned)(p + 0x08 - g_table), p + 0x08, 16, b);
}

/* Fill the patch list and c->smbios_new for one raw container. */
static int build_from_raw(SP_CTX* c, unsigned char* raw, DWORD got) {
    unsigned char* table;
    unsigned table_len;
    const unsigned char* p;
    unsigned i;

    if (got < 12) return 0;
    table_len = ((RAW_SMB*)raw)->length;
    if (table_len < 16 || 8u + table_len > got) return 0;
    table = raw + 8;
    g_table = table;
    g_table_len = table_len;

    c->smbios_patch = (SP_PATCH*)calloc(SP_MAX_PATCHES, sizeof(SP_PATCH));
    if (!c->smbios_patch) { g_table = NULL; return 0; }
    c->smbios_patch_count = 0;

    p = table;
    while (p && p + 4 <= table + table_len) {
        const SM_HDR* h = (const SM_HDR*)p;
        unsigned type = h->type;
        if (h->len < 4 || p + h->len > table + table_len) break;
        switch (type) {
        case 0:
            patch_string(c, p, 0x05, 0);   /* BIOS version                  */
            patch_string(c, p, 0x08, 2);   /* release date, kept a date     */
            break;
        case 1:
            patch_string(c, p, 0x05, 1);   /* product name                  */
            patch_string(c, p, 0x06, 0);   /* version                       */
            patch_string(c, p, 0x07, 0);   /* serial                        */
            if (h->len > 0x19) patch_string(c, p, 0x19, 0);  /* SKU         */
            if (h->len > 0x1A) patch_string(c, p, 0x1A, 0);  /* family      */
            patch_uuid(c, p);
            break;
        case 2:
            patch_string(c, p, 0x05, 1);   /* board product                 */
            patch_string(c, p, 0x06, 0);   /* version                       */
            patch_string(c, p, 0x07, 0);   /* serial                        */
            patch_string(c, p, 0x0A, 0);   /* location                      */
            break;
        case 3:
            patch_string(c, p, 0x06, 0);   /* version                       */
            patch_string(c, p, 0x07, 0);   /* serial                        */
            if (h->len > 0x08) patch_string(c, p, 0x08, 0);  /* asset tag   */
            break;
        case 4:
            patch_string(c, p, 0x10, 0);   /* processor version             */
            if (h->len > 0x22) {
                patch_string(c, p, 0x20, 0);  /* serial                    */
                patch_string(c, p, 0x21, 0);  /* asset tag                 */
                patch_string(c, p, 0x22, 0);  /* part number               */
            }
            break;
        case 17:
            /* Type 17: manufacturer 0x16, serial 0x17, asset 0x18, part 0x19.
             * 0x1A is the Attributes word, not a string index. */
            if (h->len > 0x19) {
                patch_string(c, p, 0x16, 0);  /* manufacturer              */
                patch_string(c, p, 0x17, 0);  /* serial                    */
                patch_string(c, p, 0x18, 0);  /* asset tag                 */
                patch_string(c, p, 0x19, 0);  /* part number               */
            }
            break;
        default:
            break;
        }
        if (type == 127) break;
        p = next_struct(p);
    }

    c->smbios_new = (unsigned char*)malloc(got);
    if (!c->smbios_new) { g_table = NULL; return 0; }
    memcpy(c->smbios_new, raw, got);
    for (i = 0; i < c->smbios_patch_count; ++i) {
        SP_PATCH* q = &c->smbios_patch[i];
        memcpy(c->smbios_new + 8 + q->offset, q->newb, q->len);
    }
    c->smbios_new_len = got;
    g_table = NULL;
    g_table_len = 0;
    return 1;
}

static int raw_looks_valid(const unsigned char* raw, DWORD got) {
    if (got < 12) return 0;
    return ((const RAW_SMB*)raw)->length >= 12 &&
           8u + ((const RAW_SMB*)raw)->length <= got;
}

static int read_firmware_raw(unsigned char** out, DWORD* out_len) {
    DWORD need, got;
    unsigned char* raw;
    *out = NULL; *out_len = 0;

    need = GetSystemFirmwareTable(SMBIOS_RSMB, 0, NULL, 0);
    if (need < 12) return 0;
    raw = (unsigned char*)malloc(need);
    if (!raw) return 0;
    got = GetSystemFirmwareTable(SMBIOS_RSMB, 0, raw, need);
    if (got && raw_looks_valid(raw, got)) {
        *out = raw;
        *out_len = got;
        return 1;
    }
    free(raw);
    return 0;
}

static int read_registry_raw(unsigned char** out, DWORD* out_len) {
    static const char* key = "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
    unsigned char* reg = NULL;
    DWORD reglen = 0, regtype = 0;
    *out = NULL; *out_len = 0;
    if (sp_reg_get(key, "SMBiosData", &regtype, &reg, &reglen) &&
        regtype == REG_BINARY && raw_looks_valid(reg, reglen)) {
        *out = reg;
        *out_len = reglen;
        return 1;
    }
    free(reg);
    return 0;
}

/* Driverless build: the mssmbios cache is the value this build changes, so it
 * is authoritative for scan, the BIOS mirror vector and verify.  The physical
 * firmware table is only a fallback for a machine whose cache is unreadable. */
static int read_raw_ex(unsigned char** out, DWORD* out_len, int prefer_registry) {
    if (prefer_registry) {
        if (read_registry_raw(out, out_len)) return 1;
        return read_firmware_raw(out, out_len);
    }
    if (read_firmware_raw(out, out_len)) return 1;
    return read_registry_raw(out, out_len);
}

static int read_raw(unsigned char** out, DWORD* out_len) {
    return read_raw_ex(out, out_len, 1);
}

static void copy_field(char* dst, size_t cap, const unsigned char* p,
                       unsigned field_off) {
    const char* s;
    dst[0] = 0;
    if (field_off >= ((const SM_HDR*)p)->len) return;
    s = string_at(p, p[field_off]);
    if (s && s[0]) strcpy_s(dst, cap, s);
}

static int parse_id(const unsigned char* raw, DWORD got, SP_FW_ID* out) {
    const unsigned char* table;
    unsigned table_len;
    const unsigned char* p;

    if (got < 12) return 0;
    table_len = ((const RAW_SMB*)raw)->length;
    if (table_len < 16 || 8u + table_len > got) return 0;
    table = raw + 8;
    g_table = table;
    g_table_len = table_len;

    p = table;
    while (p && p + 4 <= table + table_len) {
        const SM_HDR* h = (const SM_HDR*)p;
        unsigned type = h->type;
        if (h->len < 4 || p + h->len > table + table_len) break;
        if (type == 0) {
            copy_field(out->bios_vendor, sizeof out->bios_vendor, p, 0x04);
            copy_field(out->bios_version, sizeof out->bios_version, p, 0x05);
            copy_field(out->bios_date, sizeof out->bios_date, p, 0x08);
        } else if (type == 1) {
            copy_field(out->sys_manufacturer, sizeof out->sys_manufacturer, p, 0x04);
            copy_field(out->sys_product, sizeof out->sys_product, p, 0x05);
            copy_field(out->sys_version, sizeof out->sys_version, p, 0x06);
            copy_field(out->sys_serial, sizeof out->sys_serial, p, 0x07);
            if (h->len > 0x19)
                copy_field(out->sys_sku, sizeof out->sys_sku, p, 0x19);
            if (h->len > 0x1A)
                copy_field(out->sys_family, sizeof out->sys_family, p, 0x1A);
            if (h->len >= 0x18) {
                const unsigned char* u = p + 0x08;
                _snprintf_s(out->uuid, sizeof out->uuid, _TRUNCATE,
                            "%02X%02X%02X%02X-%02X%02X-%02X%02X-"
                            "%02X%02X-%02X%02X%02X%02X%02X%02X",
                            u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                            u[8], u[9], u[10], u[11], u[12], u[13], u[14],
                            u[15]);
            }
        } else if (type == 2) {
            copy_field(out->board_manufacturer, sizeof out->board_manufacturer, p, 0x04);
            copy_field(out->board_product, sizeof out->board_product, p, 0x05);
            copy_field(out->board_version, sizeof out->board_version, p, 0x06);
            copy_field(out->board_serial, sizeof out->board_serial, p, 0x07);
        } else if (type == 127) {
            break;
        }
        p = next_struct(p);
    }
    g_table = NULL;
    g_table_len = 0;
    return 1;
}

int sp_smbios_read_id(SP_FW_ID* out) {
    unsigned char* raw;
    DWORD got;
    int r;

    memset(out, 0, sizeof *out);
    /* Registry first: after sp_smbios_apply the mssmbios cache carries the new
     * identity, and the BIOS mirror vector must copy that, not the firmware. */
    if (!read_raw_ex(&raw, &got, 1)) return 0;
    r = parse_id(raw, got, out);
    free(raw);
    return r;
}

int sp_smbios_read_fw_id(SP_FW_ID* out) {
    unsigned char* raw;
    DWORD got;
    int r;

    memset(out, 0, sizeof *out);
    if (!read_firmware_raw(&raw, &got)) return 0;
    r = parse_id(raw, got, out);
    free(raw);
    return r;
}

int sp_smbios_scan(SP_CTX* c, int verbose) {
    unsigned char* raw;
    DWORD got;

    free(c->smbios_old); c->smbios_old = NULL; c->smbios_old_len = 0;
    free(c->smbios_new); c->smbios_new = NULL; c->smbios_new_len = 0;
    free(c->smbios_patch); c->smbios_patch = NULL; c->smbios_patch_count = 0;
    c->smbios_scan_ok = 0;

    /* Kernel mode rewrites the firmware snapshot and the physical table with
     * these patches, so the patch "old" bytes must come from that same
     * firmware blob.  Windows normalises placeholder strings ("To be filled by
     * O.E.M.", "Unknown", "00000000") to spaces in the mssmbios registry cache;
     * basing patches on the cache left every placeholder field unpatched in
     * firmware, so GetSystemFirmwareTable disagreed with the cache.  Driverless
     * mode can only write the cache, so it keeps the cache as its source. */
    if (!read_raw_ex(&raw, &got, c->kernel ? 0 : 1)) {
        sp_log(SP_LOG_ERR,
               "firmware: no valid SMBIOS table (mssmbios cache and firmware "
               "table both unreadable)");
        return 0;
    }
    c->smbios_old = (unsigned char*)malloc(got);
    if (!c->smbios_old) { free(raw); return 0; }
    memcpy(c->smbios_old, raw, got);
    c->smbios_old_len = got;

    if (!build_from_raw(c, raw, got)) {
        free(raw);
        sp_log(SP_LOG_ERR, "firmware: table parse failed");
        return 0;
    }
    free(raw);
    c->smbios_scan_ok = 1;
    if (verbose)
        sp_log(SP_LOG_OK, "firmware: %u identifying field(s), table %u bytes",
               c->smbios_patch_count, ((RAW_SMB*)c->smbios_old)->length);
    return 1;
}

static int write_mssmbios(const unsigned char* raw, unsigned len) {
    static const char* key = "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
    return sp_reg_set(key, "SMBiosData", REG_BINARY, raw, len);
}

/* Rebuild the mssmbios cache from the physical firmware table.  No journal is
 * required: the hardware is the source of truth, so this undoes any cache
 * rewrite even when the journal that described it was lost. */
int sp_smbios_heal(SP_CTX* c) {
    unsigned char* raw = NULL;
    DWORD got = 0;
    int same;

    if (!read_firmware_raw(&raw, &got)) {
        sp_log(SP_LOG_ERR, "heal: raw firmware table unreadable");
        return 0;
    }
    if (c->dry_run) {
        unsigned char* cache = NULL;
        DWORD cache_len = 0;
        same = read_registry_raw(&cache, &cache_len) && cache_len == got &&
               memcmp(cache, raw, got) == 0;
        free(cache);
        sp_log(SP_LOG_INFO,
               "heal: mssmbios cache %s raw firmware (%u bytes)",
               same ? "already equals" : "would be rebuilt from", got);
        free(raw);
        return 1;
    }
    if (!write_mssmbios(raw, got)) {
        sp_log(SP_LOG_ERR, "heal: mssmbios cache write failed (%lu)", GetLastError());
        free(raw);
        return 0;
    }
    sp_log(SP_LOG_OK, "heal: mssmbios cache rebuilt from firmware (%u bytes)", got);
    free(raw);
    return 1;
}

/* Push the same-length patch list into the physical SMBIOS table (and the
 * kernel's cached copy) through the channel.  With reverse set the old/new
 * bytes are swapped, which puts the firmware table back to its own content -
 * the driver treats an already-satisfied patch as a hit, so a restore after a
 * reboot (table already original) is harmless. */
static int smbios_kernel_apply(const unsigned char* raw, DWORD rawlen,
                               const SP_PATCH* patches, unsigned count,
                               int reverse) {
    SP_SMBIOS_HDR hdr;
    SP_PATCH* tmp = NULL;
    const SP_PATCH* send = patches;
    SP_REP rep;
    unsigned table_len, i;
    uint64_t expect0;

    memset(&rep, 0, sizeof rep);
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "firmware: kernel channel not answering - registry-only");
        return 0;
    }
    if (!raw || rawlen < 16 || !count) return 0;
    table_len = ((const RAW_SMB*)raw)->length;
    if (table_len < 16 || 8u + table_len > rawlen) return 0;
    memcpy(&expect0, raw + 8, 8);
    if (!expect0) return 0;

    if (reverse) {
        tmp = (SP_PATCH*)malloc(count * sizeof(SP_PATCH));
        if (!tmp) return 0;
        for (i = 0; i < count; ++i) {
            tmp[i] = patches[i];
            if (tmp[i].len > SP_PATCH_OLD) { free(tmp); return 0; }
            memcpy(tmp[i].old, patches[i].newb, tmp[i].len);
            memcpy(tmp[i].newb, patches[i].old, tmp[i].len);
        }
        send = tmp;
    }
    memset(&hdr, 0, sizeof hdr);
    hdr.expect0 = expect0;
    if (!sp_chan_smbios(&hdr, send, count, table_len, &rep, 5000) ||
        rep.status < 0) {
        sp_log(SP_LOG_ERR,
               "firmware: kernel table %s failed (status 0x%08x, stage 0x%02x)",
               reverse ? "revert" : "patch", (unsigned)rep.status, rep.stage);
        free(tmp);
        return 0;
    }
    sp_log(reverse ? SP_LOG_INFO : SP_LOG_OK,
           "firmware: kernel table %s (%u field(s), hits=%llu)",
           reverse ? "reverted" : "patched", count,
           (unsigned long long)rep.hits);
    free(tmp);
    return 1;
}

int sp_smbios_apply(SP_CTX* c, int restore) {
    sp_journal* j;

    if (restore) {
        unsigned char* orig = NULL;
        DWORD origlen = 0;
        unsigned char* pblob = NULL;
        DWORD pbloblen = 0;
        unsigned kind;
        char* name;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;

        j = sp_journal_open(JV_SMBIOS);
        if (!j) {
            sp_log(SP_LOG_WARN, "firmware: no journal to restore");
            return 0;
        }
        while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                              &absent, &newv, &newlen)) {
            if (kind != SP_JK_BLOB) continue;
            if (strcmp(name, "mssmbios") == 0 && oldv && oldlen >= 12) {
                orig = (unsigned char*)malloc(oldlen);
                if (!orig) break;
                memcpy(orig, oldv, oldlen);
                origlen = oldlen;
            } else if (strcmp(name, "patches") == 0 && oldv &&
                       oldlen > sizeof(unsigned)) {
                pblob = (unsigned char*)malloc(oldlen);
                if (pblob) {
                    memcpy(pblob, oldv, oldlen);
                    pbloblen = oldlen;
                }
            }
        }
        sp_journal_close(j);
        if (!orig) {
            sp_log(SP_LOG_WARN, "firmware: journal has no original blob");
            free(pblob);
            return 0;
        }
        if (pblob && sp_driver_ready()) {
            unsigned n = 0;
            memcpy(&n, pblob, sizeof n);
            if (n && n <= SP_MAX_PATCHES &&
                pbloblen >= sizeof n + n * (DWORD)sizeof(SP_PATCH))
                (void)smbios_kernel_apply(orig, origlen,
                                          (const SP_PATCH*)(pblob + sizeof n),
                                          n, 1);
        }
        if (!write_mssmbios(orig, origlen)) {
            sp_log(SP_LOG_WARN, "firmware: mssmbios cache restore failed (%lu)",
                   GetLastError());
            free(orig);
            free(pblob);
            return 0;
        }
        free(orig);
        free(pblob);
        sp_journal_remove(JV_SMBIOS);
        sp_log(SP_LOG_OK, "firmware: mssmbios cache restored");
        return 1;
    }
    if (!c->smbios_scan_ok && !sp_smbios_scan(c, c->verbose)) return 0;
    if (!c->smbios_patch_count) {
        sp_log(SP_LOG_WARN, "firmware: nothing to patch");
        return 0;
    }
    if (!c->dry_run && !c->force) {
        /* A second apply would journal values that are already spoofed and
         * lose the hardware originals.  Require an explicit restore first. */
        j = sp_journal_open(JV_SMBIOS);
        if (j) {
            sp_journal_close(j);
            sp_log(SP_LOG_WARN, "firmware: already applied; run restore before re-applying");
            return 0;
        }
    }
    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "firmware: %u field(s) would be replaced",
               c->smbios_patch_count);
        return 1;
    }
    /* Registry-only: journal the original and the patched blob, then write the
     * patched blob to the mssmbios cache.  The BIOS mirror vector runs next and
     * copies the same strings into HKLM\HARDWARE\DESCRIPTION\System\BIOS. */
    j = sp_journal_begin(JV_SMBIOS);
    if (!j) {
        sp_log(SP_LOG_ERR, "firmware: journal alloc failed");
        return 0;
    }
    {
        unsigned char* blob;
        unsigned blob_len = sizeof(unsigned) + c->smbios_patch_count * sizeof(SP_PATCH);
        blob = (unsigned char*)malloc(blob_len);
        if (!blob) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "firmware: journal alloc failed");
            return 0;
        }
        {
            unsigned n = c->smbios_patch_count;
            memcpy(blob, &n, sizeof n);
            memcpy(blob + sizeof n, c->smbios_patch, n * sizeof(SP_PATCH));
            sp_journal_blob(j, "patches", blob, blob_len, blob, blob_len);
        }
        free(blob);
        sp_journal_blob(j, "mssmbios", c->smbios_old, c->smbios_old_len,
                        c->smbios_new, c->smbios_new_len);
    }
    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "firmware: journal write failed");
        return 0;
    }

    if (write_mssmbios(c->smbios_new, c->smbios_new_len)) {
        sp_log(SP_LOG_OK, "firmware: mssmbios cache updated (%u field(s))",
               c->smbios_patch_count);
    } else {
        sp_log(SP_LOG_ERR, "firmware: mssmbios cache write failed (%lu)",
               GetLastError());
        sp_journal_remove(JV_SMBIOS);
        c->errors++;
        return 0;
    }

    if (c->kernel) {
        if (!smbios_kernel_apply(c->smbios_old, c->smbios_old_len,
                                 c->smbios_patch, c->smbios_patch_count, 0)) {
            sp_log(SP_LOG_ERR,
                   "firmware: kernel mode requested but the physical table was "
                   "not patched");
            c->errors++;
            return 0;
        }
        sp_log(SP_LOG_OK,
               "firmware: physical table and kernel cache patched; "
               "GetSystemFirmwareTable returns the replacement identity");
    } else {
        sp_log(SP_LOG_WARN,
               "firmware: registry-only - GetSystemFirmwareTable still returns the "
               "physical table; Windows may rebuild this cache at boot");
    }
    return 1;
}

int sp_smbios_verify(SP_CTX* c) {
    unsigned char* raw;
    DWORD got;
    unsigned spoofed = 0, original = 0, changed = 0, recs = 0;
    sp_journal* j;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    (void)c;
    /* The physical table was never patched in this build; the mssmbios cache is
     * the live value the registry consumers see. */
    if (!read_registry_raw(&raw, &got)) {
        sp_log(SP_LOG_WARN, "firmware: mssmbios registry cache unreadable");
        return 1;
    }
    j = sp_journal_open(JV_SMBIOS);
    if (!j) {
        free(raw);
        sp_log(SP_LOG_WARN, "firmware: no journal to verify");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        if (kind != SP_JK_BLOB || strcmp(name, "mssmbios") != 0) continue;
        ++recs;
        if (newlen == got && memcmp(raw, newv, got) == 0) ++spoofed;
        else if (oldlen == got && memcmp(raw, oldv, got) == 0) ++original;
        else ++changed;
    }
    sp_journal_close(j);
    free(raw);
    if (!recs) {
        sp_log(SP_LOG_WARN, "firmware: journal has no mssmbios record");
        return 1;
    }
    sp_log(original ? SP_LOG_WARN : (spoofed ? SP_LOG_OK : SP_LOG_WARN),
           "firmware: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    return (int)(original + changed);
}

/* Read-only preflight report.  The driverless build only rewrites the
 * mssmbios registry cache, so this logs the strings the physical firmware
 * table still returns.  It changes nothing and never affects the verdict. */
int sp_smbios_residual_report(void) {
    unsigned char* raw = NULL;
    DWORD got = 0;
    unsigned char* table;
    unsigned table_len;
    const unsigned char* p;
    int found = 0;

    if (!read_firmware_raw(&raw, &got)) {
        sp_log(SP_LOG_INFO,
               "residual: firmware table unreadable (nothing to compare)");
        return 0;
    }
    if (got < 12) { free(raw); return 0; }
    table_len = ((RAW_SMB*)raw)->length;
    if (table_len < 16 || 8u + table_len > got) {
        free(raw);
        sp_log(SP_LOG_WARN, "residual: firmware table malformed");
        return 0;
    }
    table = raw + 8;
    g_table = table;
    g_table_len = table_len;

    p = table;
    while (p && p + 4 <= table + table_len) {
        const SM_HDR* h = (const SM_HDR*)p;
        if (h->len < 4 || p + h->len > table + table_len) break;
        if (h->type == 0) {
            char vendor[160], version[160], date[160];
            copy_field(vendor, sizeof vendor, p, 0x04);
            copy_field(version, sizeof version, p, 0x05);
            copy_field(date, sizeof date, p, 0x08);
            sp_log(SP_LOG_WARN,
                   "residual: firmware BIOS vendor=\"%s\" version=\"%s\" date=\"%s\"",
                   vendor, version, date);
            ++found;
        } else if (h->type == 1) {
            char mfr[160], prod[160], serial[160];
            char uuid[40] = "";
            copy_field(mfr, sizeof mfr, p, 0x04);
            copy_field(prod, sizeof prod, p, 0x05);
            copy_field(serial, sizeof serial, p, 0x07);
            if (h->len >= 0x18) {
                const unsigned char* u = p + 0x08;
                _snprintf_s(uuid, sizeof uuid, _TRUNCATE,
                            "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
                            "%02X%02X%02X%02X%02X%02X",
                            u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
                            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            }
            sp_log(SP_LOG_WARN,
                   "residual: firmware system mfr=\"%s\" product=\"%s\" "
                   "serial=\"%s\" uuid=\"%s\"",
                   mfr, prod, serial, uuid);
            ++found;
        } else if (h->type == 2) {
            char mfr[160], prod[160], serial[160];
            copy_field(mfr, sizeof mfr, p, 0x04);
            copy_field(prod, sizeof prod, p, 0x05);
            copy_field(serial, sizeof serial, p, 0x07);
            sp_log(SP_LOG_WARN,
                   "residual: firmware board mfr=\"%s\" product=\"%s\" serial=\"%s\"",
                   mfr, prod, serial);
            ++found;
        } else if (h->type == 127) {
            break;
        }
        p = next_struct(p);
    }
    g_table = NULL;
    g_table_len = 0;

    {
        int m = sp_smbios_cache_matches_firmware();
        if (m == 1)
            sp_log(SP_LOG_INFO,
                   "residual: mssmbios cache identity matches firmware (Windows may "
                   "blank placeholders)");
        else if (m == 0)
            sp_log(SP_LOG_WARN,
                   "residual: mssmbios cache identity differs from firmware (registry "
                   "view spoofed)");
        else
            sp_log(SP_LOG_WARN, "residual: mssmbios cache unreadable");
    }
    free(raw);
    return found;
}

/* Compare the registry cache Windows exposes to the raw firmware table.  A
 * mismatch is exactly the signal a kernel anti-cheat can use to tell that the
 * SMBIOS view was rewritten in user mode.
 *
 * The two blobs are not byte-identical on a clean machine: at boot Windows
 * blanks placeholder strings ("To be filled by O.E.M.", "Unknown",
 * "00000000", ...) to spaces and regenerates an all-FF system UUID.  Comparing
 * raw bytes therefore reports a false positive.  Instead this compares only the
 * identifying string fields the spoofer changes, with placeholders normalised
 * to empty; UUID is skipped because Windows generates its own. */
typedef struct {
    unsigned char type;
    unsigned char n;
    unsigned char off[6];
} SM_ID_MAP;

static const SM_ID_MAP g_id_map[] = {
    {  0, 3, { 0x04, 0x05, 0x08, 0x00, 0x00, 0x00 } },
    {  1, 6, { 0x04, 0x05, 0x06, 0x07, 0x19, 0x1A } },
    {  2, 5, { 0x04, 0x05, 0x06, 0x07, 0x0A, 0x00 } },
    {  3, 3, { 0x06, 0x07, 0x08, 0x00, 0x00, 0x00 } },
    {  4, 4, { 0x10, 0x20, 0x21, 0x22, 0x00, 0x00 } },
    { 17, 4, { 0x16, 0x17, 0x18, 0x19, 0x00, 0x00 } }
};

static const char* g_placeholders[] = {
    "to be filled by o.e.m.", "unknown", "not specified", "none",
    "default string", "oem", "n/a", "not available", "invalid",
    "system serial number", "base board serial number",
    "chassis serial number", "0123456789", "1234567890"
};

static void norm_placeholder(const char* s, char* out, size_t cap) {
    size_t i, n;
    int all_zero = 1;

    out[0] = 0;
    if (!s) return;
    while (*s == ' ') ++s;
    n = strlen(s);
    while (n && s[n - 1] == ' ') --n;
    if (!n) return;
    for (i = 0; i < n; ++i) {
        if (s[i] != '0' && s[i] != ' ') { all_zero = 0; break; }
    }
    if (all_zero) return;
    for (i = 0; i < sizeof g_placeholders / sizeof g_placeholders[0]; ++i) {
        if (strlen(g_placeholders[i]) == n &&
            _strnicmp(s, g_placeholders[i], n) == 0)
            return;
    }
    if (n >= cap) n = cap - 1;
    memcpy(out, s, n);
    out[n] = 0;
}

/* Build a canonical "type.offset=value;" signature of the identity strings. */
static char* identity_sig(const unsigned char* blob, DWORD len) {
    unsigned table_len;
    const unsigned char* table;
    const unsigned char* p;
    char* sig;
    size_t cap, used = 0;
    unsigned mi;

    if (len < 12) return NULL;
    table_len = ((const RAW_SMB*)blob)->length;
    if (table_len < 16 || 8u + table_len > len) return NULL;
    table = blob + 8;
    cap = (size_t)table_len * 8 + 8192;
    sig = (char*)malloc(cap);
    if (!sig) return NULL;
    sig[0] = 0;
    g_table = table;
    g_table_len = table_len;

    p = table;
    while (p && p + 4 <= table + table_len) {
        const SM_HDR* h = (const SM_HDR*)p;
        if (h->len < 4 || p + h->len > table + table_len) break;
        for (mi = 0; mi < sizeof g_id_map / sizeof g_id_map[0]; ++mi) {
            const SM_ID_MAP* m = &g_id_map[mi];
            unsigned k;
            if (h->type != m->type) continue;
            for (k = 0; k < m->n; ++k) {
                unsigned fo = m->off[k];
                char v[256], nv[256];
                const char* s;
                int w;
                v[0] = 0;
                if (fo < h->len) {
                    s = string_at(p, p[fo]);
                    if (s) strcpy_s(v, sizeof v, s);
                }
                norm_placeholder(v, nv, sizeof nv);
                if (used >= cap) break;
                w = _snprintf_s(sig + used, cap - used, _TRUNCATE, "%u.%02X=%s;",
                                m->type, fo, nv);
                if (w < 0) { used = cap - 1; break; }
                used += (size_t)w;
            }
            break;
        }
        if (h->type == 127) break;
        p = next_struct(p);
    }
    g_table = NULL;
    g_table_len = 0;
    sig[used < cap ? used : cap - 1] = 0;
    return sig;
}

static int identity_blobs_match(const unsigned char* a, DWORD alen,
                                const unsigned char* b, DWORD blen) {
    char* sa = identity_sig(a, alen);
    char* sb = identity_sig(b, blen);
    int r;

    if (!sa || !sb) {
        free(sa);
        free(sb);
        return -1;
    }
    r = strcmp(sa, sb) == 0 ? 1 : 0;
    free(sa);
    free(sb);
    return r;
}

int sp_smbios_cache_matches_firmware(void) {
    unsigned char* raw = NULL;
    unsigned char* cache = NULL;
    DWORD raw_len = 0, cache_len = 0;
    int r;

    if (!read_firmware_raw(&raw, &raw_len) || !read_registry_raw(&cache, &cache_len)) {
        free(raw);
        free(cache);
        return -1;
    }
    r = identity_blobs_match(raw, raw_len, cache, cache_len);
    free(raw);
    free(cache);
    return r;
}

/* ---- identity-comparison self-test ------------------------------------ */

static unsigned put_str(unsigned char* t, const char* s) {
    size_t n = strlen(s) + 1;
    memcpy(t, s, n);
    return (unsigned)n;
}

static unsigned put_type1(unsigned char* t, const char* mfr, const char* prod,
                          const char* ver, const char* serial, const char* sku,
                          const char* family, unsigned char uuid_byte) {
    unsigned off;
    memset(t, 0, 0x1B);
    t[0] = 1; t[1] = 0x1B;
    t[0x04] = 1; t[0x05] = 2; t[0x06] = 3; t[0x07] = 4;
    memset(t + 0x08, uuid_byte, 16);
    t[0x19] = 5; t[0x1A] = 6;
    off = 0x1B;
    off += put_str(t + off, mfr);
    off += put_str(t + off, prod);
    off += put_str(t + off, ver);
    off += put_str(t + off, serial);
    off += put_str(t + off, sku);
    off += put_str(t + off, family);
    t[off++] = 0; t[off++] = 0;
    return off;
}

static unsigned put_type2(unsigned char* t, const char* mfr, const char* prod,
                          const char* ver, const char* serial, const char* asset,
                          const char* location) {
    unsigned off;
    memset(t, 0, 0x0F);
    t[0] = 2; t[1] = 0x0F;
    t[0x04] = 1; t[0x05] = 2; t[0x06] = 3; t[0x07] = 4;
    t[0x08] = 5; t[0x0A] = 6;
    off = 0x0F;
    off += put_str(t + off, mfr);
    off += put_str(t + off, prod);
    off += put_str(t + off, ver);
    off += put_str(t + off, serial);
    off += put_str(t + off, asset);
    off += put_str(t + off, location);
    t[off++] = 0; t[off++] = 0;
    return off;
}

static unsigned build_ident_blob(unsigned char* out, const char* sys_prod,
                                 const char* sys_serial, const char* sys_sku,
                                 const char* board_prod, const char* board_serial,
                                 unsigned char uuid_byte) {
    unsigned off, table_len;
    const unsigned table_off = 8;

    off = table_off;
    off += put_type1(out + off, "Micro-Star", sys_prod, "1.0", sys_serial,
                     sys_sku, "Unknown", uuid_byte);
    off += put_type2(out + off, "Micro-Star", board_prod, "1.0", board_serial,
                     "Unknown", "To be filled by O.E.M.");
    out[off++] = 127; out[off++] = 4; out[off++] = 0; out[off++] = 0;
    out[off++] = 0; out[off++] = 0;
    table_len = off - table_off;
    out[0] = 0; out[1] = 3; out[2] = 3; out[3] = 0;
    out[4] = (unsigned char)(table_len & 0xFF);
    out[5] = (unsigned char)((table_len >> 8) & 0xFF);
    out[6] = (unsigned char)((table_len >> 16) & 0xFF);
    out[7] = (unsigned char)((table_len >> 24) & 0xFF);
    return off;
}

/* Windows blanks placeholders and regenerates the UUID, which must not read as
 * tampering; a changed serial or product must. */
static int identity_selftest(void) {
    unsigned char fw[512], cache[512], spoof[512];
    unsigned fl, cl, sl;
    int fails = 0;

    fl = build_ident_blob(fw, "MS-7C95", "REAL-SERIAL", "To be filled by O.E.M.",
                          "B550M PRO-VDH", "BRD-REAL", 0xFF);
    cl = build_ident_blob(cache, "MS-7C95", "REAL-SERIAL", "   ",
                          "B550M PRO-VDH", "BRD-REAL", 0x00);
    sl = build_ident_blob(spoof, "MS-5C49", "FAKE-SERIAL", "   ",
                          "B134M PRO-VDH", "BRD-FAKE", 0x00);

    if (identity_blobs_match(fw, fl, cache, cl) != 1) {
        sp_log(SP_LOG_ERR,
               "firmware selftest: placeholder/UUID normalisation FAIL");
        ++fails;
    }
    if (identity_blobs_match(fw, fl, spoof, sl) != 0) {
        sp_log(SP_LOG_ERR, "firmware selftest: spoof detection FAIL");
        ++fails;
    }
    if (identity_blobs_match(cache, cl, spoof, sl) != 0) {
        sp_log(SP_LOG_ERR, "firmware selftest: cache/spoof comparison FAIL");
        ++fails;
    }
    if (!fails)
        sp_log(SP_LOG_OK,
               "firmware selftest: identity normalisation ok (placeholders/UUID "
               "ignored, spoof detected)");
    return fails;
}

int sp_smbios_selftest(void) {
    /* Synthetic table: Type 1 (system) with SerialNumber="REAL1234" and a
     * UUID.  The patch pass must preserve structure length and change bytes. */
    unsigned char t[256];
    unsigned off = 0, fails = 0, i;
    SP_CTX c;
    SP_PATCH* patches;
    unsigned n;

    memset(t, 0, sizeof t);
    t[off++] = 1; t[off++] = 0x1B; t[off++] = 0; t[off++] = 0;
    t[off++] = 1; t[off++] = 0; t[off++] = 0; t[off++] = 1;
    memset(t + off, 0x22, 16); off += 16;
    t[off++] = 1; t[off++] = 2; t[off++] = 3;
    t[off++] = 'R'; t[off++] = 'E'; t[off++] = 'A'; t[off++] = 'L'; t[off++] = '1';
    t[off++] = '2'; t[off++] = '3'; t[off++] = '4'; t[off++] = 0;
    t[off++] = 'P'; t[off++] = 'R'; t[off++] = 'O'; t[off++] = 'D'; t[off++] = 0;
    t[off++] = 'V'; t[off++] = 'E'; t[off++] = 'R'; t[off++] = 0;
    t[off++] = 'S'; t[off++] = 'K'; t[off++] = 'U'; t[off++] = 0;
    t[off++] = 'F'; t[off++] = 'A'; t[off++] = 'M'; t[off++] = 0;
    t[off++] = 0; t[off++] = 0;
    t[off++] = 127; t[off++] = 4; t[off++] = 0; t[off++] = 0;
    t[off++] = 0; t[off++] = 0;

    patches = (SP_PATCH*)calloc(SP_MAX_PATCHES, sizeof(SP_PATCH));
    if (!patches) return 0;
    memset(&c, 0, sizeof c);
    c.smbios_patch = patches;
    g_table = t;
    g_table_len = off;
    {
        const unsigned char* p = t;
        patch_string(&c, p, 0x07, 0);
        patch_uuid(&c, p);
    }
    n = c.smbios_patch_count;
    for (i = 0; i < n; ++i) {
        if (patches[i].len == 0 ||
            memcmp(patches[i].old, patches[i].newb, patches[i].len) == 0)
            ++fails;
        if (patches[i].offset + patches[i].len > off) ++fails;
    }
    if (n < 2) ++fails;
    g_table = NULL; g_table_len = 0;
    free(patches);
    fails += (unsigned)identity_selftest();
    if (fails) {
        sp_log(SP_LOG_ERR, "firmware selftest: FAIL (%u)", fails);
        return 0;
    }
    sp_log(SP_LOG_OK, "firmware selftest: ok (%u patches)", n);
    return 1;
}
