/* spoof_smbios.c - firmware (SMBIOS) vector.
 *
 * The table is read with GetSystemFirmwareTable('RSMB'), parsed here, and every
 * identifying string is replaced in place with a same-length value.  The
 * kernel driver maps the physical table (its address comes from a signature in
 * ntoskrnl) and applies the same edits, so WMI, GetSystemFirmwareTable and the
 * mssmbios cache all agree.  The raw blob is also written to
 * HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData.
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
    else
        sp_mutate_serial(src, repl, sizeof repl);
    if ((unsigned)strlen(repl) != len) return;
    add_patch(c, (unsigned)(src - (const char*)g_table), src, len, repl);
}

static void patch_uuid(SP_CTX* c, const unsigned char* p) {
    unsigned char b[16];
    if (((const SM_HDR*)p)->len < 0x18) return;
    sp_random(b, sizeof b);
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

/* The firmware API is authoritative: the driver patches the physical table the
 * kernel maps for every RSMB query, so a scan after apply sees the replacement.
 * The mssmbios registry value is only a mirror written for tools that read it
 * directly; using it as the scan source would treat a stale mirror as the
 * original identity after a reboot. */
static int read_raw(unsigned char** out, DWORD* out_len) {
    static const char* key = "SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
    unsigned char* reg = NULL;
    DWORD reglen = 0, regtype = 0;
    DWORD need, got;
    unsigned char* raw;
    *out = NULL; *out_len = 0;

    need = GetSystemFirmwareTable(SMBIOS_RSMB, 0, NULL, 0);
    if (need >= 12) {
        raw = (unsigned char*)malloc(need);
        if (!raw) return 0;
        got = GetSystemFirmwareTable(SMBIOS_RSMB, 0, raw, need);
        if (got && raw_looks_valid(raw, got)) {
            *out = raw;
            *out_len = got;
            return 1;
        }
        free(raw);
    }

    if (sp_reg_get(key, "SMBiosData", &regtype, &reg, &reglen) &&
        regtype == REG_BINARY && raw_looks_valid(reg, reglen)) {
        *out = reg;
        *out_len = reglen;
        return 1;
    }
    free(reg);
    return 0;
}

static void copy_field(char* dst, size_t cap, const unsigned char* p,
                       unsigned field_off) {
    const char* s;
    dst[0] = 0;
    if (field_off >= ((const SM_HDR*)p)->len) return;
    s = string_at(p, p[field_off]);
    if (s && s[0]) strcpy_s(dst, cap, s);
}

int sp_smbios_read_id(SP_FW_ID* out) {
    unsigned char* raw;
    DWORD got;
    unsigned char* table;
    unsigned table_len;
    const unsigned char* p;

    memset(out, 0, sizeof *out);
    if (!read_raw(&raw, &got)) return 0;
    if (got < 12) { free(raw); return 0; }
    table_len = ((RAW_SMB*)raw)->length;
    if (table_len < 16 || 8u + table_len > got) { free(raw); return 0; }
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
            if (h->len > 0x19)
                copy_field(out->sys_sku, sizeof out->sys_sku, p, 0x19);
            if (h->len > 0x1A)
                copy_field(out->sys_family, sizeof out->sys_family, p, 0x1A);
        } else if (type == 2) {
            copy_field(out->board_manufacturer, sizeof out->board_manufacturer, p, 0x04);
            copy_field(out->board_product, sizeof out->board_product, p, 0x05);
            copy_field(out->board_version, sizeof out->board_version, p, 0x06);
        } else if (type == 127) {
            break;
        }
        p = next_struct(p);
    }
    g_table = NULL;
    g_table_len = 0;
    free(raw);
    return 1;
}

int sp_smbios_scan(SP_CTX* c, int verbose) {
    unsigned char* raw;
    DWORD got;

    free(c->smbios_old); c->smbios_old = NULL; c->smbios_old_len = 0;
    free(c->smbios_new); c->smbios_new = NULL; c->smbios_new_len = 0;
    free(c->smbios_patch); c->smbios_patch = NULL; c->smbios_patch_count = 0;
    c->smbios_scan_ok = 0;

    if (!read_raw(&raw, &got)) {
        sp_log(SP_LOG_ERR, "firmware: GetSystemFirmwareTable failed (%lu)",
               GetLastError());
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

static int apply_physical(SP_CTX* c, const SP_PATCH* patch, unsigned count,
                          unsigned reverse, uint64_t* physical, uint64_t* hits,
                          uint64_t* blocks, uint32_t* stage) {
    SP_SMBIOS_HDR hdr;
    SP_REP rep;
    SP_PATCH* work;
    unsigned i, len;
    int rc;

    *physical = 0; *hits = 0; *blocks = 0; *stage = 0;
    if (!c->have_driver) return 0;
    work = (SP_PATCH*)malloc(count * sizeof(SP_PATCH));
    if (!work) return 0;
    memcpy(work, patch, count * sizeof(SP_PATCH));
    if (reverse) {
        for (i = 0; i < count; ++i) {
            unsigned char tmp[SP_PATCH_OLD];
            memcpy(tmp, work[i].newb, work[i].len);
            memcpy(work[i].newb, work[i].old, work[i].len);
            memcpy(work[i].old, tmp, work[i].len);
        }
    }
    len = ((RAW_SMB*)c->smbios_old)->length;
    memset(&hdr, 0, sizeof hdr);
    hdr.count = count;
    hdr.table_len = len;
    memcpy(&hdr.expect0, c->smbios_old + 8, 8);
    rc = sp_chan_smbios(&hdr, work, count, len, &rep, 8000);
    free(work);
    if (!rc) return 0;
    *physical = rep.physical;
    *hits = rep.hits;
    *blocks = rep.blocks;
    *stage = rep.stage;
    return rep.status >= 0 && rep.stage == SP_ST_SMBIOS_OK;
}

int sp_smbios_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    int ok = 1;

    if (restore) {
        unsigned char* orig = NULL;
        DWORD origlen = 0;
        unsigned char* newblob = NULL;
        DWORD newblob_len = 0;
        int phys_done = 1;
        int cache_done = 1;
        int have_patch_rec = 0;

        /* The patch list and the original blob are separate records, and the
         * patch record was written first.  Read the original blob in a first
         * pass so the reverse request can carry the same length and header the
         * driver's fallback path needs. */
        j = sp_journal_open(JV_SMBIOS);
        if (!j) { sp_log(SP_LOG_WARN, "firmware: no journal to restore"); return 0; }
        {
            unsigned kind;
            char* name;
            DWORD type, oldlen, newlen;
            unsigned char *oldv, *newv;
            int absent;
            while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                                  &absent, &newv, &newlen)) {
                if (kind != SP_JK_BLOB || strcmp(name, "mssmbios") != 0) continue;
                if (!oldv || oldlen < 12) continue;
                orig = (unsigned char*)malloc(oldlen);
                if (orig) { memcpy(orig, oldv, oldlen); origlen = oldlen; }
                if (newv && newlen) {
                    newblob = (unsigned char*)malloc(newlen);
                    if (newblob) { memcpy(newblob, newv, newlen); newblob_len = newlen; }
                }
            }
        }
        sp_journal_close(j);

        j = sp_journal_open(JV_SMBIOS);
        if (j) {
            unsigned kind;
            char* name;
            DWORD type, oldlen, newlen;
            unsigned char *oldv, *newv;
            int absent;
            while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                                  &absent, &newv, &newlen)) {
                unsigned n, i;
                SP_PATCH* rev;
                if (kind != SP_JK_BLOB || strcmp(name, "patches") != 0) continue;
                if (oldlen < sizeof(unsigned)) continue;
                memcpy(&n, oldv, sizeof n);
                if (!n || oldlen < sizeof n + n * sizeof(SP_PATCH)) continue;
                have_patch_rec = 1;
                rev = (SP_PATCH*)malloc(n * sizeof(SP_PATCH));
                if (!rev) { phys_done = 0; continue; }
                memcpy(rev, oldv + sizeof n, n * sizeof(SP_PATCH));
                for (i = 0; i < n; ++i) {
                    unsigned char tmp[SP_PATCH_OLD];
                    memcpy(tmp, rev[i].newb, rev[i].len);
                    memcpy(rev[i].newb, rev[i].old, rev[i].len);
                    memcpy(rev[i].old, tmp, rev[i].len);
                }
                if (c->have_driver) {
                    SP_SMBIOS_HDR hdr;
                    SP_REP rep;
                    unsigned tlen = 0;
                    memset(&hdr, 0, sizeof hdr);
                    hdr.count = n;
                    if (orig && origlen >= 12) {
                        unsigned l = ((RAW_SMB*)orig)->length;
                        if (l >= 16 && 8u + l <= origlen) {
                            hdr.table_len = l;
                            memcpy(&hdr.expect0, orig + 8, 8);
                            tlen = l;
                        }
                    }
                    if (sp_chan_smbios(&hdr, rev, n, tlen, &rep, 5000) &&
                        rep.status >= 0 && rep.stage == SP_ST_SMBIOS_OK)
                        sp_log(SP_LOG_INFO, "firmware: physical table restored");
                    else {
                        phys_done = 0;
                        sp_log(SP_LOG_WARN, "firmware: reverse patch stage 0x%x", rep.stage);
                    }
                }
                free(rev);
            }
            sp_journal_close(j);
        }

        if (!phys_done && have_patch_rec) {
            /* The reverse request only rewrites bytes that still carry the
             * spoofed guard.  After a reboot the table already holds the
             * firmware's own strings, so the guard does not match and the
             * driver reports drift; confirm against the live table before
             * keeping the journal.  This runs before the cache write so a
             * still-patched cache cannot be masked by the restore itself. */
            unsigned char* live = NULL;
            DWORD live_len = 0;
            if (!read_raw(&live, &live_len))
                sp_log(SP_LOG_WARN, "firmware: cannot read the live table; "
                                    "journal kept");
            else if (orig && live_len == origlen &&
                     memcmp(live, orig, live_len) == 0) {
                phys_done = 1;
                sp_log(SP_LOG_INFO, "firmware: live table already holds the originals");
            } else if (newblob && live_len == newblob_len &&
                       memcmp(live, newblob, live_len) == 0) {
                sp_log(SP_LOG_WARN, "firmware: live table is still spoofed");
            } else if (c->force) {
                phys_done = 1;
                sp_log(SP_LOG_WARN, "firmware: accepting a table that matches "
                                    "neither journal side (--force)");
            } else {
                sp_log(SP_LOG_WARN, "firmware: live table matches neither journal "
                                    "side; re-run with --force to accept it");
            }
            free(live);
        }

        if (orig) {
            if (!write_mssmbios(orig, origlen)) {
                sp_log(SP_LOG_WARN, "firmware: mssmbios cache restore failed (%lu)",
                       GetLastError());
                cache_done = 0;
            }
            free(orig);
        }
        free(newblob);
        if (!phys_done || !cache_done) {
            if (!phys_done)
                sp_log(SP_LOG_WARN, "firmware: physical table is still patched; journal kept "
                                    "(load the driver and re-run restore, or reboot)");
            else
                sp_log(SP_LOG_WARN, "firmware: mssmbios cache not restored; journal kept");
            return 0;
        }
        sp_journal_remove(JV_SMBIOS);
        sp_log(SP_LOG_OK, "firmware: restored");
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
    if (!c->have_driver) {
        sp_log(SP_LOG_ERR, "firmware: kernel driver is required for the physical table");
        c->errors++;
        return 0;
    }

    /* Journal before touching the firmware: the record is what makes a restore
     * possible, so it must exist before the first byte changes.  If the patch
     * request then fails, nothing was written and the journal is removed. */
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

    {
        uint64_t physical, hits, blocks;
        uint32_t stage;
        if (!apply_physical(c, c->smbios_patch, c->smbios_patch_count, 0,
                            &physical, &hits, &blocks, &stage)) {
            sp_log(SP_LOG_ERR, "firmware: driver refused patches (stage 0x%x, hits=%llu, blocks=%llu)",
                   stage, (unsigned long long)hits, (unsigned long long)blocks);
            sp_journal_remove(JV_SMBIOS);
            c->errors++;
            return 0;
        }
        sp_log(SP_LOG_OK, "firmware: table 0x%llx, %llu field(s) patched, %llu drift",
               (unsigned long long)physical, (unsigned long long)hits,
               (unsigned long long)blocks);
    }

    if (write_mssmbios(c->smbios_new, c->smbios_new_len))
        sp_log(SP_LOG_OK, "firmware: mssmbios cache updated");
    else {
        sp_log(SP_LOG_WARN, "firmware: mssmbios cache write failed (%lu)",
               GetLastError());
        ok = 0;
    }

    return ok;
}

int sp_smbios_verify(SP_CTX* c) {
    unsigned char* raw;
    DWORD got;
    unsigned spoofed = 0, original = 0, changed = 0;
    sp_journal* j;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    (void)c;
    if (!read_raw(&raw, &got)) { sp_log(SP_LOG_WARN, "firmware: unreadable"); return 0; }
    j = sp_journal_open(JV_SMBIOS);
    if (!j) {
        free(raw);
        sp_log(SP_LOG_WARN, "firmware: no journal to verify");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        if (kind != SP_JK_BLOB || strcmp(name, "mssmbios") != 0) continue;
        if (newlen == got && memcmp(raw, newv, got) == 0) ++spoofed;
        else if (oldlen == got && memcmp(raw, oldv, got) == 0) ++original;
        else ++changed;
    }
    sp_journal_close(j);
    free(raw);
    sp_log(original ? SP_LOG_WARN : (spoofed ? SP_LOG_OK : SP_LOG_WARN),
           "firmware: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    return (int)(original + changed);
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
    if (fails) {
        sp_log(SP_LOG_ERR, "firmware selftest: FAIL (%u)", fails);
        return 0;
    }
    sp_log(SP_LOG_OK, "firmware selftest: ok (%u patches)", n);
    return 1;
}
