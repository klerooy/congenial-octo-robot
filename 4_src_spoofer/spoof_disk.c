/* spoof_disk.c - disk identity vector (PnP cache + optional kernel hook).
 *
 * User side enumerates physical drives through IOCTL_STORAGE_QUERY_PROPERTY,
 * keeps the exact strings the storage stack returns, and generates same-length
 * replacements.  Without a kernel hook the IOCTL descriptor cannot be changed,
 * so this vector rewrites the PnP cache that WMI, SetupAPI and Win32_DiskDrive
 * read (FriendlyName / DeviceDesc / Model).  The raw serial returned by
 * IOCTL_STORAGE_QUERY_PROPERTY stays real; verify reports that honestly.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifndef IOCTL_STORAGE_QUERY_PROPERTY
#define IOCTL_STORAGE_QUERY_PROPERTY 0x002D1400u
#endif
#define STORAGE_DEVICE_PROPERTY 0u
#define STORAGE_ADAPTER_PROPERTY 1u
#define SCSI_ENUM_KEY "SYSTEM\\CurrentControlSet\\Enum\\SCSI"

typedef struct {
    unsigned Version;
    unsigned Size;
    unsigned char DeviceType;
    unsigned char DeviceTypeModifier;
    unsigned char RemovableMedia;
    unsigned char CommandQueueing;
    unsigned VendorIdOffset;
    unsigned ProductIdOffset;
    unsigned ProductRevisionOffset;
    unsigned SerialNumberOffset;
    unsigned BusType;
    unsigned RawPropertiesLength;
} STOR_DESC;

static int read_descriptor(int index, SP_DISK_ID* id, int verbose) {
    char path[64];
    HANDLE h;
    unsigned char out[4096];
    DWORD got = 0;
    struct { unsigned prop, type; unsigned char more[16]; } q;
    STOR_DESC* d;
    int ok = 0;

    _snprintf_s(path, sizeof path, _TRUNCATE, "\\\\.\\PhysicalDrive%d", index);
    h = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (verbose >= 3)
            sp_log(SP_LOG_DEBUG, "disk %d: open failed (%lu)", index, GetLastError());
        return 0;
    }
    memset(&q, 0, sizeof q);
    q.prop = STORAGE_DEVICE_PROPERTY;
    q.type = 0;                    /* PropertyStandardQuery */
    memset(out, 0, sizeof out);
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof q,
                        out, sizeof out, &got, NULL) && got >= 36) {
        d = (STOR_DESC*)out;
        memset(id, 0, sizeof *id);
        strcpy_s(id->path, sizeof id->path, path);
        if (d->ProductIdOffset && d->ProductIdOffset < got)
            strncpy_s(id->model, sizeof id->model, (char*)out + d->ProductIdOffset,
                      _TRUNCATE);
        if (!id->model[0] && d->VendorIdOffset && d->VendorIdOffset < got)
            strncpy_s(id->model, sizeof id->model, (char*)out + d->VendorIdOffset,
                      _TRUNCATE);
        if (d->ProductRevisionOffset && d->ProductRevisionOffset < got)
            strncpy_s(id->rev, sizeof id->rev, (char*)out + d->ProductRevisionOffset,
                      _TRUNCATE);
        if (d->SerialNumberOffset && d->SerialNumberOffset < got)
            strncpy_s(id->serial, sizeof id->serial, (char*)out + d->SerialNumberOffset,
                      _TRUNCATE);
        ok = id->serial[0] || id->model[0];
        if (verbose >= 2 && ok)
            sp_log(SP_LOG_DEBUG, "disk %d: model=\"%s\" rev=\"%s\" serial=\"%s\"",
                   index, id->model, id->rev, id->serial);
    }
    CloseHandle(h);
    return ok;
}

int sp_disk_scan(SP_CTX* c, int verbose) {
    unsigned i, found = 0, misses = 0;
    c->disk.count = 0;
    c->disk_scan_ok = 0;
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        if (!read_descriptor((int)i, &id, verbose)) { ++misses; continue; }
        misses = 0;
        c->disk.rule[found].oldid = id;
        c->disk.rule[found].newid = id;
        ++found;
    }
    c->disk.count = found;
    c->disk_scan_ok = found > 0;
    if (verbose && found)
        sp_log(SP_LOG_OK, "disk: %u physical drive(s)", found);
    return (int)found;
}

static void make_replacement(const SP_DISK_ID* old, SP_DISK_ID* out) {
    unsigned tries;
    *out = *old;
    if (old->serial[0]) {
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_serial(old->serial, out->serial, sizeof out->serial);
            if (strcmp(out->serial, old->serial) != 0) break;
        }
    }
    if (old->model[0]) {
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_model(old->model, out->model, sizeof out->model);
            if (strcmp(out->model, old->model) != 0) break;
        }
    }
    if (old->rev[0]) {
        for (tries = 0; tries < 16; ++tries) {
            sp_mutate_serial(old->rev, out->rev, sizeof out->rev);
            if (strcmp(out->rev, old->rev) != 0) break;
        }
    }
}

static const char* find_ci(const char* hay, const char* needle) {
    size_t nlen = strlen(needle);
    if (!nlen) return NULL;
    for (; *hay; ++hay)
        if (_strnicmp(hay, needle, nlen) == 0) return hay;
    return NULL;
}

/* Replace old_model (or, failing that, old_serial) inside one cached PnP
 * string.  The replacement has the same length because both mutators preserve
 * the source length.  Returns 1 when a value was written and journaled. */
static int patch_cached_string(sp_journal* j, const char* ipath,
                               const char* name, const SP_DISK_ID* oldid,
                               const SP_DISK_ID* newid) {
    char cur[512], neu[512];
    const char* pos;
    unsigned char* oldraw = NULL;
    DWORD oldtype = 0, oldlen = 0, type;
    int had;

    if (!sp_reg_get_str(ipath, name, cur, sizeof cur)) return 0;
    strcpy_s(neu, sizeof neu, cur);

    pos = oldid->model[0] ? find_ci(neu, oldid->model) : NULL;
    if (pos && newid->model[0] && strlen(oldid->model) == strlen(newid->model)) {
        memcpy((char*)pos, newid->model, strlen(oldid->model));
    } else {
        pos = oldid->serial[0] ? find_ci(neu, oldid->serial) : NULL;
        if (!pos || !newid->serial[0] ||
            strlen(oldid->serial) != strlen(newid->serial))
            return 0;
        memcpy((char*)pos, newid->serial, strlen(oldid->serial));
    }
    if (strcmp(cur, neu) == 0) return 0;

    had = sp_reg_get(ipath, name, &oldtype, &oldraw, &oldlen);
    type = (had && oldtype == REG_EXPAND_SZ) ? REG_EXPAND_SZ : REG_SZ;
    if (!sp_reg_set(ipath, name, type, neu, (DWORD)strlen(neu) + 1)) {
        free(oldraw);
        return 0;
    }
    sp_journal_reg(j, ipath, name, type, oldraw, oldlen, !had, neu,
                   (DWORD)strlen(neu) + 1);
    free(oldraw);
    return 1;
}

/* Win32_DiskDrive.Model and the SetupAPI friendly name come from the PnP
 * cache, not from the storage descriptor.  Patch every Enum\SCSI instance that
 * caches the old model (and any cached description that embeds the serial).
 * The instance *key name* is generated by the port driver and is not changed;
 * the values are what WMI and SetupAPI show. */
static int patch_pnp_names(sp_journal* j, const SP_DISK_ID* oldid,
                           const SP_DISK_ID* newid) {
    static const char* names[] = { "FriendlyName", "DeviceDesc", "Model" };
    char** vendors = NULL;
    unsigned vc = 0, vi, hits = 0;
    if ((!oldid->model[0] && !oldid->serial[0]) ||
        (strcmp(oldid->model, newid->model) == 0 &&
         strcmp(oldid->serial, newid->serial) == 0))
        return 0;
    if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) return 0;
    for (vi = 0; vi < vc; ++vi) {
        char vpath[512];
        char** inst = NULL;
        unsigned ic = 0, ii;
        _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s",
                    SCSI_ENUM_KEY, vendors[vi]);
        if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
        for (ii = 0; ii < ic; ++ii) {
            char ipath[768];
            unsigned ni;
            _snprintf_s(ipath, sizeof ipath, _TRUNCATE, "%s\\%s",
                        vpath, inst[ii]);
            for (ni = 0; ni < sizeof names / sizeof names[0]; ++ni)
                hits += (unsigned)patch_cached_string(j, ipath, names[ni],
                                                      oldid, newid);
        }
        sp_reg_free_list(inst, ic);
    }
    sp_reg_free_list(vendors, vc);
    return (int)hits;
}

/* ---- HARDWARE\DEVICEMAP\Scsi (volatile inquiry mirror) ------------------ */
/* The port driver writes the inquiry result here at enumeration: the serial
 * verbatim in SerialNumber, the model/revision in Identifier and InquiryData,
 * and the serial-derived ASCII designator (NVMe EUI) in DeviceIdentifierPage.
 * None of these follow the IOCTL hook, so an anti-cheat could read the real
 * serial out of the registry even while every descriptor reply is rewritten.
 * The values are same-length in-place edits and are journaled with the disk
 * vector; the hive is volatile, so a reboot also drops them. */
#define DEVMAP_KEY "HARDWARE\\DEVICEMAP\\Scsi"

static int ascii_alnum_form(const char* src, char* out, size_t cap) {
    size_t i, o = 0;
    for (i = 0; src[i]; ++i) {
        char c = src[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z')) {
            if (o + 1 >= cap) return 0;
            out[o++] = c;
        }
    }
    out[o] = 0;
    return o > 0;
}

/* Exact same-length replacement over a binary value.  Registry strings keep
 * their trailing NUL/padding, so the caller bounds len to the string body. */
static int bin_replace(unsigned char* b, DWORD len, const char* oldt,
                       const char* newt) {
    size_t n = strlen(oldt), m = strlen(newt);
    DWORD i;
    int hits = 0;
    if (!n || n != m || len < n) return 0;
    for (i = 0; i + n <= len; ++i) {
        if (memcmp(b + i, oldt, n) == 0) {
            memcpy(b + i, newt, n);
            ++hits;
            i += (DWORD)n - 1;
        }
    }
    return hits;
}

/* Number of leading bytes of tok that the fixed-width segment starts with.
 * SCSI product/revision fields are NUL- or space-padded, so a shortened value
 * still matches its full string prefix. */
static size_t seg_prefix(const unsigned char* seg, size_t seglen,
                         const char* tok) {
    size_t i, n = strlen(tok);
    if (!n) return 0;
    for (i = 0; i < n && i < seglen; ++i) {
        if (seg[i] == 0 || seg[i] != (unsigned char)tok[i]) break;
    }
    return i;
}

static int seg_put(unsigned char* seg, size_t seglen, const char* oldtok,
                   const char* newtok) {
    size_t m = seg_prefix(seg, seglen, oldtok), n = strlen(newtok);
    if (m < 4 || n < m) return 0;
    memcpy(seg, newtok, m);
    return 1;
}

typedef int (*VAL_EDIT)(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                        const SP_DISK_ID* newid);

static int edit_serial(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                       const SP_DISK_ID* newid) {
    if (len < 2) return 0;
    return bin_replace(b, len - 1, oldid->serial, newid->serial);
}
static int edit_identifier(unsigned char* b, DWORD len,
                           const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    int changed = 0;
    if (len < 28) return 0;
    changed |= seg_put(b + 8, 16, oldid->model, newid->model);
    changed |= seg_put(b + 24, 4, oldid->rev, newid->rev);
    return changed;
}
static int edit_inquiry(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                        const SP_DISK_ID* newid) {
    int changed = 0;
    if (len < 36) return 0;
    changed |= seg_put(b + 16, 16, oldid->model, newid->model);
    changed |= seg_put(b + 32, 4, oldid->rev, newid->rev);
    return changed;
}
static int edit_devid(unsigned char* b, DWORD len, const SP_DISK_ID* oldid,
                      const SP_DISK_ID* newid) {
    char oa[64], na[64];
    int changed = 0;
    if (len <= 8) return 0;
    changed += bin_replace(b + 8, len - 8, oldid->serial, newid->serial);
    if (ascii_alnum_form(oldid->serial, oa, sizeof oa) &&
        ascii_alnum_form(newid->serial, na, sizeof na) &&
        strlen(oa) == strlen(na))
        changed += bin_replace(b + 8, len - 8, oa, na);
    return changed;
}

static int devicemap_value(sp_journal* j, const char* path, const char* name,
                           DWORD want, VAL_EDIT edit,
                           const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    DWORD type = 0, len = 0;
    unsigned char* raw = NULL;
    unsigned char* neu;
    if (!sp_reg_get(path, name, &type, &raw, &len)) return 0;
    if (type != want || !len) { free(raw); return 0; }
    neu = malloc(len);
    if (!neu) { free(raw); return 0; }
    memcpy(neu, raw, len);
    if (!edit(neu, len, oldid, newid) || memcmp(neu, raw, len) == 0) {
        free(neu); free(raw);
        return 0;
    }
    if (!sp_reg_set(path, name, type, neu, len)) {
        free(neu); free(raw);
        return 0;
    }
    sp_journal_reg(j, path, name, type, raw, len, 0, neu, len);
    free(neu); free(raw);
    return 1;
}

static int patch_lun_key(sp_journal* j, const char* path,
                         const SP_DISK_ID* oldid, const SP_DISK_ID* newid) {
    int hits = 0;
    hits += devicemap_value(j, path, "SerialNumber", REG_SZ, edit_serial,
                            oldid, newid);
    hits += devicemap_value(j, path, "Identifier", REG_SZ, edit_identifier,
                            oldid, newid);
    hits += devicemap_value(j, path, "InquiryData", REG_BINARY, edit_inquiry,
                            oldid, newid);
    hits += devicemap_value(j, path, "DeviceIdentifierPage", REG_BINARY,
                            edit_devid, oldid, newid);
    return hits;
}

typedef int (*LUN_FN)(void* ctx, const char* path);

typedef struct {
    sp_journal* j;
    const SP_DISK_ID* oldid;
    const SP_DISK_ID* newid;
} LUN_PATCH;

static int devicemap_luns(const char* path, int depth, LUN_FN fn, void* ctx) {
    char** names = NULL;
    unsigned count = 0, i;
    int calls = 0;
    if (depth > 3 || !sp_reg_enum_subkeys(path, &names, &count)) return 0;
    for (i = 0; i < count; ++i) {
        char next[512];
        if (_snprintf_s(next, sizeof next, _TRUNCATE, "%s\\%s", path,
                        names[i]) <= 0)
            continue;
        if (_strnicmp(names[i], "Logical Unit Id", 15) == 0)
            calls += fn(ctx, next);
        else
            calls += devicemap_luns(next, depth + 1, fn, ctx);
    }
    sp_reg_free_list(names, count);
    return calls;
}

static int patch_lun_ctx(void* ctx, const char* path) {
    LUN_PATCH* p = (LUN_PATCH*)ctx;
    return patch_lun_key(p->j, path, p->oldid, p->newid);
}

static int patch_devicemap(sp_journal* j, const SP_DISK_ID* oldid,
                           const SP_DISK_ID* newid) {
    LUN_PATCH p;
    p.j = j;
    p.oldid = oldid;
    p.newid = newid;
    return devicemap_luns(DEVMAP_KEY, 0, patch_lun_ctx, &p);
}

static unsigned disk_make_rules(SP_RULE* out, unsigned cap,
                                const SP_DISK_ID* oldid, const SP_DISK_ID* newid,
                                unsigned count) {
    unsigned i, n = 0;
    for (i = 0; i < count && n < cap; ++i) {
        SP_RULE* r = &out[n];
        size_t sl = strlen(oldid[i].serial);
        size_t ml = strlen(oldid[i].model);
        size_t rl = strlen(oldid[i].rev);
        if (sl != strlen(newid[i].serial) || ml != strlen(newid[i].model) ||
            rl != strlen(newid[i].rev))
            continue;
        if (sl >= sizeof r->old_serial || ml >= sizeof r->old_model ||
            rl >= sizeof r->old_rev)
            continue;
        memset(r, 0, sizeof *r);
        r->serial_len = (uint32_t)sl;
        r->model_len = (uint32_t)ml;
        r->rev_len = (uint32_t)rl;
        memcpy(r->old_serial, oldid[i].serial, sl);
        memcpy(r->new_serial, newid[i].serial, sl);
        memcpy(r->old_model, oldid[i].model, ml);
        memcpy(r->new_model, newid[i].model, ml);
        memcpy(r->old_rev, oldid[i].rev, rl);
        memcpy(r->new_rev, newid[i].rev, rl);
        ++n;
    }
    return n;
}

/* Arm or disarm the kernel IOCTL_STORAGE_QUERY_PROPERTY hook.  The wire rule
 * carries the same-length original and replacement runs; the driver rewrites a
 * reply only when the original bytes are still present, so the call is
 * idempotent.  Returns 1 when the channel accepted the request. */
static int disk_kernel_apply(SP_CTX* c, int enable) {
    SP_RULE rules[SP_MAX_DISKS];
    SP_DISK_HDR hdr;
    SP_REP rep;
    unsigned n = 0;

    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "disk: kernel channel not answering - falling back to registry-only");
        return 0;
    }
    memset(&hdr, 0, sizeof hdr);
    memset(rules, 0, sizeof rules);

    if (enable) {
        if (!c->disk_scan_ok && !sp_disk_scan(c, c->verbose)) return 0;
        n = 0;
        {
            unsigned i;
            for (i = 0; i < c->disk.count && n < SP_MAX_DISKS; ++i) {
                unsigned one = disk_make_rules(&rules[n], 1,
                                               &c->disk.rule[i].oldid,
                                               &c->disk.rule[i].newid, 1);
                if (!one)
                    sp_log(SP_LOG_WARN,
                           "disk %u: identity too long for the kernel rule", i);
                n += one;
            }
        }
        if (!n) {
            sp_log(SP_LOG_ERR, "disk: kernel mode has no usable drive rule");
            return 0;
        }
    }

    if (!sp_chan_disk(&hdr, rules, n, enable, &rep, 5000) || rep.status < 0) {
        sp_log(SP_LOG_ERR,
               "disk: kernel %s failed (status 0x%08x, stage 0x%02x)",
               enable ? "arm" : "disarm", (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(enable ? SP_LOG_OK : SP_LOG_INFO,
           "disk: kernel hook %s (%u rule(s), hits=%llu)",
           enable ? "armed" : "disarmed", n, (unsigned long long)rep.hits);
    return 1;
}

/* Patch the cached copies in pool memory (classpnp descriptor, storport unit
 * extension, NVMe identify data, big-pool buffers).  Returns 1 on success; the
 * driver reports how many runs it actually replaced. */
static int disk_ram_apply(SP_CTX* c) {
    SP_RULE rules[SP_MAX_DISKS];
    SP_REP rep;
    unsigned n = 0, i;
    if (!sp_driver_ready()) return 0;
    for (i = 0; i < c->disk.count && n < SP_MAX_DISKS; ++i)
        n += disk_make_rules(&rules[n], 1, &c->disk.rule[i].oldid,
                             &c->disk.rule[i].newid, 1);
    if (!n) return 0;
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk_ram(rules, n, &rep, 180000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "disk: cached-identity patch failed (status 0x%08x, stage 0x%02x)",
               (unsigned)rep.status, rep.stage);
        return 0;
    }
    if (!rep.hits)
        sp_log(SP_LOG_WARN,
               "disk: cached-identity sweep replaced nothing (%llu range(s), "
               "%llu bytes); the descriptor may revert to the real serial after "
               "park", (unsigned long long)rep.blocks,
               (unsigned long long)rep.physical);
    else
        sp_log(SP_LOG_OK,
               "disk: cached identity patched in kernel RAM (%llu run(s), %llu "
               "range(s), %llu bytes)", (unsigned long long)rep.hits,
               (unsigned long long)rep.blocks,
               (unsigned long long)rep.physical);
    if (rep.done)
        sp_log(SP_LOG_INFO,
               "disk: %u cached run(s) written through read-only pool pages",
               (unsigned)rep.done);
    if (rep.reserved)
        sp_log(SP_LOG_INFO,
               "disk: %u cached run(s) left untouched in read-only image pages",
               (unsigned)rep.reserved);
    return rep.hits ? 1 : 0;
}

/* Reverse the pool-memory patch before the journal is reverted.  The journal
 * blob still holds the real (oldid) and fake (newid) pairs; the replacement is
 * sent as newid -> oldid so the storage stack's cached copies name the real
 * drive again.  A wrong-direction pass would be a no-op, not corruption: the
 * sweep only rewrites runs that still contain the source token. */
static int disk_ram_revert(void) {
    sp_journal* j;
    SP_RULE rules[SP_MAX_DISKS];
    SP_REP rep;
    unsigned kind, n = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!sp_driver_ready()) return 0;
    j = sp_journal_open(JV_DISK);
    if (!j) return 0;
    while (n < SP_MAX_DISKS &&
           sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID oldid, newid;
        unsigned got;
        if (kind != SP_JK_BLOB || oldlen != sizeof oldid ||
            newlen != sizeof newid)
            continue;
        memcpy(&oldid, oldv, sizeof oldid);
        memcpy(&newid, newv, sizeof newid);
        got = disk_make_rules(&rules[n], SP_MAX_DISKS - n, &newid, &oldid, 1);
        if (!got)
            sp_log(SP_LOG_WARN,
                   "disk: cached-identity reverse skipped for \"%s\"",
                   oldid.model);
        n += got;
    }
    sp_journal_close(j);
    if (!n) return 0;

    memset(&rep, 0, sizeof rep);
    if (!sp_chan_disk_ram(rules, n, &rep, 180000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "disk: cached-identity reverse failed (status 0x%08x, stage "
               "0x%02x); a reboot clears it", (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(SP_LOG_OK,
           "disk: cached identity restored in kernel RAM (%llu run(s), %llu "
           "range(s))", (unsigned long long)rep.hits,
           (unsigned long long)rep.blocks);
    return 1;
}

int sp_disk_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    unsigned i, reg_hits = 0, dm_hits = 0;

    if (restore) {
        unsigned drift = 0;
        int n;

        /* The physical descriptor hook is independent of the journal: disarm
         * it first so the real serial is visible again even on a machine whose
         * journal was lost.  The pool-memory patch is reversed while the
         * journal still holds the pairs. */
        if (sp_driver_ready()) (void)disk_kernel_apply(c, 0);
        (void)disk_ram_revert();

        n = sp_journal_revert(JV_DISK, c->force, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "disk: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "disk: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "disk: %u registry value(s) drifted; journal kept", drift);
            return 0;
        }
        sp_journal_remove(JV_DISK);
        sp_log(SP_LOG_OK, "disk: restored %d registry value(s), drift=%u", n, drift);
        return 1;
    }

    if (!c->disk_scan_ok && !sp_disk_scan(c, c->verbose)) {
        sp_log(SP_LOG_ERR, "disk: no physical drives");
        return 0;
    }

    if (c->dry_run) {
        for (i = 0; i < c->disk.count; ++i) {
            SP_DISK_ID newid;
            make_replacement(&c->disk.rule[i].oldid, &newid);
            /* PnP runs after disk and reuses this plan even in a dry run; a
             * local copy alone would make the PnP dry run compare the model
             * with itself and report "no match". */
            c->disk.rule[i].newid = newid;
            sp_log(SP_LOG_INFO,
                   "disk %u: model \"%s\" -> \"%s\" (%s)",
                   i, c->disk.rule[i].oldid.model, newid.model,
                   c->kernel ? "kernel IOCTL hook + PnP cache"
                             : "PnP cache; IOCTL serial stays real");
            if (sp_reg_key_exists(DEVMAP_KEY))
                sp_log(SP_LOG_INFO,
                       "disk %u: DEVICEMAP inquiry mirror would also be "
                       "rewritten (serial/model/revision)", i);
        }
        return 1;
    }

    /* Kernel mode: compute the replacement identity once and hand that exact
     * value to both the descriptor hook and the registry cache.  make_replacement
     * is randomised, so recomputing it per consumer would leave the IOCTL reply
     * and the PnP cache showing different strings. */
    if (c->kernel) {
        for (i = 0; i < c->disk.count; ++i)
            make_replacement(&c->disk.rule[i].oldid, &c->disk.rule[i].newid);
        if (!disk_kernel_apply(c, 1)) {
            sp_log(SP_LOG_ERR,
                   "disk: kernel mode requested but the descriptor hook did not arm");
            return 0;
        }
    }

    j = sp_journal_begin(JV_DISK);
    if (!j) { sp_log(SP_LOG_ERR, "disk: journal alloc failed"); return 0; }

    for (i = 0; i < c->disk.count; ++i) {
        SP_DISK_ID oldid = c->disk.rule[i].oldid;
        SP_DISK_ID newid;
        int hits;
        if (c->kernel) newid = c->disk.rule[i].newid;
        else make_replacement(&oldid, &newid);
        c->disk.rule[i].newid = newid;

        hits = patch_pnp_names(j, &oldid, &newid);
        if (hits) {
            reg_hits += (unsigned)hits;
            sp_log(SP_LOG_OK,
                   "disk %u: %d PnP value(s) changed, model \"%s\" -> \"%s\"",
                   i, hits, oldid.model, newid.model);
        } else {
            sp_log(SP_LOG_WARN,
                   "disk %u: no PnP cache value matched \"%s\"; model and serial "
                   "remain real", i, oldid.model);
        }

        /* HARDWARE\DEVICEMAP\Scsi is a separate, plaintext copy written by the
         * port driver.  It is patched for every disk vector, including the
         * registry-only mode, because no IOCTL hook reaches it either way. */
        {
            int dm = patch_devicemap(j, &oldid, &newid);
            if (dm) {
                dm_hits += (unsigned)dm;
                sp_log(SP_LOG_OK,
                       "disk %u: %d DEVICEMAP value(s) changed (SerialNumber/"
                       "Identifier/InquiryData)", i, dm);
            } else if (sp_reg_key_exists(DEVMAP_KEY)) {
                sp_log(SP_LOG_WARN,
                       "disk %u: DEVICEMAP did not match \"%s\"; the inquiry "
                       "mirror keeps the real serial", i, oldid.model);
            }
        }

        /* The blob records the serial plan; restore uses it for reporting. */
        sp_journal_blob(j, oldid.path[0] ? oldid.path : "disk",
                        &oldid, sizeof oldid, &newid, sizeof newid);
        sp_log(SP_LOG_INFO,
               "disk %u: serial \"%s\" -> \"%s\" (%s)",
               i, oldid.serial, newid.serial,
               c->kernel ? "kernel IOCTL hook" : "IOCTL unchanged");
    }

    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "disk: journal write failed");
        return 0;
    }

    /* The registry copy is settled; now rewrite the copies that live in the
     * storage stack's pool memory.  Park unloads this image later, so the hook
     * cannot be the thing that keeps the identity consistent. */
    if (c->kernel) (void)disk_ram_apply(c);

    if (c->kernel) {
        sp_log(SP_LOG_OK,
               "disk: kernel hook armed; IOCTL_STORAGE_QUERY_PROPERTY, WMI and "
               "SetupAPI now agree on the replacement identity");
    } else if (!reg_hits) {
        sp_log(SP_LOG_WARN,
               "disk: registry-only mode changed no PnP value; the disk serial "
               "is still the real one");
    } else {
        sp_log(SP_LOG_WARN,
               "disk: registry-only - WMI/SetupAPI show the new model; "
               "IOCTL_STORAGE_QUERY_PROPERTY still returns the real serial");
    }
    return 1;
}
/* Park unloads the IRP hook, so the descriptor is then served straight from the
 * storage stack's cached inquiry buffer - the one OP_DISK_RAM rewrote.  This
 * compares the live reply with the replacement identity recorded in the disk
 * journal (the same pair survives a process restart, unlike the apply plan) and
 * counts drives that still name the original hardware.  Read-only. */
int sp_disk_park_report(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, bad = 0, seen = 0;
    char* tag;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    if (!j) return 0;
    while (sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID oldid, newid, live;
        const char* p;
        int idx = -1;
        if (kind != SP_JK_BLOB || oldlen != sizeof oldid ||
            newlen != sizeof newid)
            continue;
        memcpy(&oldid, oldv, sizeof oldid);
        memcpy(&newid, newv, sizeof newid);
        p = strstr(oldid.path, "PhysicalDrive");
        if (p) idx = atoi(p + 13);
        if (idx < 0) continue;
        ++seen;
        if (!read_descriptor(idx, &live, 0)) continue;
        if (newid.serial[0] && strcmp(live.serial, newid.serial) != 0) {
            sp_log(SP_LOG_WARN,
                   "park: %s still returns serial \"%s\" (journal wants "
                   "\"%s\")", live.path, live.serial, newid.serial);
            ++bad;
        } else if (newid.model[0] && strcmp(live.model, newid.model) != 0) {
            sp_log(SP_LOG_WARN,
                   "park: %s returns the original model \"%s\" (journal wants "
                   "\"%s\")", live.path, live.model, newid.model);
            ++bad;
        }
    }
    sp_journal_close(j);
    if (seen && !bad)
        sp_log(SP_LOG_OK,
               "park: disk descriptor matches the journaled replacement "
               "identity with the image unloaded");
    return (int)bad;
}

int sp_disk_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, spoofed = 0, original = 0, changed = 0;
    unsigned regs = 0, blobs = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) {
        sp_log(SP_LOG_WARN, "disk: no journal to verify");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;

        if (kind == SP_JK_BLOB) { ++blobs; continue; }
        if (kind != SP_JK_REG) continue;
        ++regs;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livetype == type && livelen == newlen &&
            memcmp(live, newv, newlen) == 0)
            ++spoofed;
        else if (!absent && livetype == type && livelen == oldlen &&
                 memcmp(live, oldv, oldlen) == 0)
            ++original;
        else
            ++changed;
        free(live);
    }
    sp_journal_close(j);

    if (!regs) {
        sp_log(SP_LOG_WARN,
               "disk: registry-only mode changed no PnP value; IOCTL serial is "
               "still real (blobs=%u)", blobs);
        sp_log(SP_LOG_WARN, "disk: SPOOFED=0 ORIGINAL=0 CHANGED=0");
        return 1;               /* applied nothing: not a successful verify */
    }
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "disk: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}

/* Read-only preflight report: what IOCTL_STORAGE_QUERY_PROPERTY still returns.
 * The kernel build only rewrites the PnP cache, so the storage descriptor
 * keeps the physical model and serial.  Changes nothing. */
int sp_disk_residual_report(void) {
    unsigned i, found = 0, misses = 0;
    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        if (!read_descriptor((int)i, &id, 1)) { ++misses; continue; }
        misses = 0;
        sp_log(SP_LOG_WARN,
               "residual: %s model=\"%s\" rev=\"%s\" serial=\"%s\" "
               "(IOCTL_STORAGE_QUERY_PROPERTY)",
               id.path, id.model, id.rev, id.serial);
        ++found;
    }
    if (!found)
        sp_log(SP_LOG_INFO,
               "residual: no physical drive descriptor readable (elevation needed?)");
    return (int)found;
}

/* True when the PnP vendor key (Disk&Ven_..&Prod_<token>) names this model.
 * The token keeps hyphens but replaces spaces with underscores and may be
 * truncated, so a prefix match is the reliable test. */
static int key_prod_matches(const char* vendor_key, const char* model) {
    const char* p = find_ci(vendor_key, "Prod_");
    char norm[256];
    size_t i;
    if (!p) return 0;
    p += 5;
    for (i = 0; model[i] && i + 1 < sizeof norm; ++i)
        norm[i] = model[i] == ' ' ? '_' : model[i];
    norm[i] = 0;
    return p[0] && _strnicmp(p, norm, strlen(p)) == 0;
}

/* Walk the SCSI PnP cache and compare (or restore) FriendlyName/Model against
 * the IOCTL descriptor.  c==NULL means read-only.  Returns the number of
 * values restored when heal is set. */
static int disk_pnp_sync(SP_CTX* c, int heal, unsigned* mismatches) {
    static const char* names[] = { "FriendlyName", "Model" };
    unsigned i, misses = 0, bad = 0, fixed = 0;
    int dry = c ? c->dry_run : 1;

    for (i = 0; i < SP_MAX_DISKS && misses < 4; ++i) {
        SP_DISK_ID id;
        char model[128];
        char** vendors = NULL;
        unsigned vc = 0, vi;
        size_t m;

        if (!read_descriptor((int)i, &id, 1)) { ++misses; continue; }
        misses = 0;
        strcpy_s(model, sizeof model, id.model);
        m = strlen(model);
        while (m && model[m - 1] == ' ') model[--m] = 0;
        if (!model[0]) continue;

        if (!sp_reg_enum_subkeys(SCSI_ENUM_KEY, &vendors, &vc)) continue;
        for (vi = 0; vi < vc; ++vi) {
            char vpath[512];
            char** inst = NULL;
            unsigned ic = 0, ii;
            if (!key_prod_matches(vendors[vi], model)) continue;
            _snprintf_s(vpath, sizeof vpath, _TRUNCATE, "%s\\%s",
                        SCSI_ENUM_KEY, vendors[vi]);
            if (!sp_reg_enum_subkeys(vpath, &inst, &ic)) continue;
            for (ii = 0; ii < ic; ++ii) {
                char ipath[768];
                unsigned ni;
                _snprintf_s(ipath, sizeof ipath, _TRUNCATE, "%s\\%s",
                            vpath, inst[ii]);
                for (ni = 0; ni < sizeof names / sizeof names[0]; ++ni) {
                    char cur[512] = "";
                    if (!sp_reg_get_str(ipath, names[ni], cur, sizeof cur))
                        continue;
                    if (_stricmp(cur, model) == 0) continue;
                    ++bad;
                    if (!heal) {
                        sp_log(SP_LOG_WARN,
                               "consistency: MISMATCH disk %s \"%s\" != hardware "
                               "\"%s\"", names[ni], cur, model);
                        continue;
                    }
                    if (dry) {
                        sp_log(SP_LOG_INFO, "heal: disk %s \"%s\" -> \"%s\"",
                               names[ni], cur, model);
                        continue;
                    }
                    if (sp_reg_set_str(ipath, names[ni], model)) {
                        sp_log(SP_LOG_OK, "heal: disk %s -> \"%s\"", names[ni],
                               model);
                        ++fixed;
                    } else {
                        sp_log(SP_LOG_WARN, "heal: disk %s write failed (%lu)",
                               names[ni], GetLastError());
                    }
                }
            }
            sp_reg_free_list(inst, ic);
        }
        sp_reg_free_list(vendors, vc);
    }
    if (mismatches) *mismatches = bad;
    return (int)fixed;
}

int sp_disk_heal(SP_CTX* c) {
    unsigned bad = 0;
    int fixed = disk_pnp_sync(c, 1, &bad);
    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "heal: disk PnP plan (%u mismatch(es))", bad);
        return 1;
    }
    if (bad && !fixed) {
        sp_log(SP_LOG_WARN,
               "heal: disk PnP values still disagree with the IOCTL descriptor");
        return 0;
    }
    sp_log(SP_LOG_OK, "heal: disk PnP rebuilt from IOCTL (%d value(s))", fixed);
    return 1;
}

int sp_disk_pnp_mismatch_report(void) {
    unsigned bad = 0;
    (void)disk_pnp_sync(NULL, 0, &bad);
    return (int)bad;
}

/* ---- read-only DEVICEMAP leak report ----------------------------------- */
/* After apply, the journal blob holds the real identity (oldid); the registry
 * copy should no longer contain any of it.  This walks the same LUN keys the
 * patch touched and counts values that still expose the real serial, model or
 * revision - the cross-check an anti-cheat performs against a spoofed cache. */
static int bin_contains(const unsigned char* b, DWORD len, const char* tok) {
    size_t n = strlen(tok), i;
    if (!n || len < n) return 0;
    for (i = 0; i + n <= len; ++i)
        if (memcmp(b + i, tok, n) == 0) return 1;
    return 0;
}

static int reg_has_token(const char* path, const char* name, const char* tok) {
    DWORD type = 0, len = 0;
    unsigned char* raw = NULL;
    int hit;
    if (!tok || !tok[0]) return 0;
    if (!sp_reg_get(path, name, &type, &raw, &len)) return 0;
    hit = bin_contains(raw, len, tok);
    free(raw);
    return hit;
}

typedef struct {
    const SP_DISK_ID* id;
    unsigned hits;
} LEAK_CTX;

static int leak_lun(void* ctx, const char* path) {
    LEAK_CTX* k = (LEAK_CTX*)ctx;
    char oa[64];
    unsigned h = 0;
    h += reg_has_token(path, "SerialNumber", k->id->serial);
    h += reg_has_token(path, "Identifier", k->id->model);
    h += reg_has_token(path, "Identifier", k->id->rev);
    h += reg_has_token(path, "InquiryData", k->id->model);
    h += reg_has_token(path, "DeviceIdentifierPage", k->id->serial);
    if (ascii_alnum_form(k->id->serial, oa, sizeof oa))
        h += reg_has_token(path, "DeviceIdentifierPage", oa);
    k->hits += h;
    return 0;
}

int sp_disk_devicemap_report(void) {
    sp_journal* j = sp_journal_open(JV_DISK);
    unsigned kind, hits = 0, disks = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;

    if (!j) {
        sp_log(SP_LOG_INFO,
               "consistency: DEVICEMAP check skipped (no disk journal)");
        return 0;
    }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                           &newv, &newlen)) {
        SP_DISK_ID id;
        LEAK_CTX k;
        if (kind != SP_JK_BLOB || oldlen != sizeof id) continue;
        memcpy(&id, oldv, sizeof id);
        k.id = &id;
        k.hits = 0;
        devicemap_luns(DEVMAP_KEY, 0, leak_lun, &k);
        if (k.hits) {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH DEVICEMAP still exposes \"%s\" "
                   "(serial \"%s\", %u value(s))", id.model, id.serial, k.hits);
            hits += k.hits;
        }
        ++disks;
    }
    sp_journal_close(j);
    if (!disks) return 0;
    if (!hits)
        sp_log(SP_LOG_OK,
               "consistency: DEVICEMAP inquiry mirror matches the spoofed "
               "identity");
    return (int)hits;
}
/* ---- offline selftest for the DEVICEMAP value editors ------------------- */
/* The buffers below reproduce the two layouts this machine actually writes:
 * a SATA LUN (28-char Identifier with the model at +8 and the 4-char revision
 * at +24; 36-byte InquiryData with the model at +16 and the revision at +32)
 * and an NVMe LUN (DeviceIdentifierPage carrying "eui." followed by the serial
 * in ASCII hex, which is why the editors also try the alphanumeric form). */
int sp_disk_selftest(void) {
    SP_DISK_ID oldid, newid;
    unsigned char b[12];
    unsigned char seg[16];
    unsigned char idb[29];
    unsigned char inq[36];
    unsigned char dev[44];
    unsigned char eui[16];
    int fails = 0;
    memset(&oldid, 0, sizeof oldid);
    memset(&newid, 0, sizeof newid);
    strcpy_s(oldid.model, sizeof oldid.model, "TOSHIBA-TR200");
    strcpy_s(oldid.rev, sizeof oldid.rev, "SBFA13.1");
    strcpy_s(oldid.serial, sizeof oldid.serial, "98TB7533K4FP");
    strcpy_s(newid.model, sizeof newid.model, "TOSHIBA-TR262");
    strcpy_s(newid.rev, sizeof newid.rev, "QWER99.9");
    strcpy_s(newid.serial, sizeof newid.serial, "11TB9933M7GQ");
    /* Every occurrence is replaced, same length in and out. */
    memset(b, 0, sizeof b);
    memcpy(b, "ABC123ABC", 9);
    if (bin_replace(b, 9, "ABC", "XYZ") != 2 || memcmp(b, "XYZ123XYZ", 9) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: bin_replace FAIL");
        ++fails;
    }
    /* Fixed-width identifier segment: only the matched prefix is overwritten,
     * so the space/NUL padding stays. */
    memset(seg, ' ', sizeof seg);
    memcpy(seg, "TOSHIBA-TR200", 13);
    if (!seg_put(seg, sizeof seg, "TOSHIBA-TR200", "TOSHIBA-TR262") ||
        memcmp(seg, "TOSHIBA-TR262   ", 16) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: seg_put FAIL");
        ++fails;
    }
    /* A shorter replacement cannot be written into a wider run without moving
     * the following field; the editor must refuse instead of truncating. */
    if (seg_put(seg, sizeof seg, "TOSHIBA-TR262", "TOSHIBA")) {
        sp_log(SP_LOG_ERR, "disk selftest: seg_put short-run guard FAIL");
        ++fails;
    }
    /* Identifier: "        TOSHIBA-TR200   SBFA" + NUL. */
    memset(idb, 0, sizeof idb);
    memcpy(idb, "        TOSHIBA-TR200   SBFA", 28);
    if (!edit_identifier(idb, sizeof idb, &oldid, &newid) ||
        memcmp(idb + 8, "TOSHIBA-TR262   ", 16) != 0 ||
        memcmp(idb + 24, "QWER", 4) != 0 || idb[28] != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: Identifier layout FAIL");
        ++fails;
    }
    /* InquiryData: model at +16 with the terminator preserved, revision +32. */
    memset(inq, 0, sizeof inq);
    memcpy(inq + 16, "TOSHIBA-TR200", 13);
    inq[30] = inq[31] = ' ';
    memcpy(inq + 32, "SBFA", 4);
    if (!edit_inquiry(inq, sizeof inq, &oldid, &newid) ||
        memcmp(inq + 16, "TOSHIBA-TR262", 13) != 0 || inq[29] != 0 ||
        memcmp(inq + 32, "QWER", 4) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: InquiryData layout FAIL");
        ++fails;
    }
    /* NVMe DeviceIdentifierPage: 8-byte header, "eui." and the serial in hex.
     * The alphanumeric form of the serial is what appears there, so the plain
     * dotted serial must not match on its own. */
    strcpy_s(oldid.serial, sizeof oldid.serial,
             "0000_0000_0000_0000_707C_18B1_FEF5_25A5.");
    strcpy_s(newid.serial, sizeof newid.serial,
             "1111_1111_1111_1111_8A9D_29C2_0F06_36B6.");
    memset(dev, 0, sizeof dev);
    dev[1] = 0x83; dev[3] = 0x28;
    dev[4] = 3; dev[5] = 8; dev[7] = 0x24;
    memcpy(dev + 8, "eui.0000000000000000707C18B1FEF525A5", 36);
    if (!edit_devid(dev, sizeof dev, &oldid, &newid) ||
        memcmp(dev + 8, "eui.11111111111111118A9D29C20F0636B6", 36) != 0) {
        sp_log(SP_LOG_ERR, "disk selftest: DeviceIdentifierPage FAIL");
        ++fails;
    }
    /* SATA page carries a raw 8-byte EUI, not the serial: nothing must change. */
    memset(eui, 0, sizeof eui);
    eui[1] = 0x83; eui[3] = 0x0C;
    eui[8] = 0x58; eui[9] = 0xCE; eui[15] = 0x3C;
    strcpy_s(oldid.serial, sizeof oldid.serial, "98TB7533K4FP");
    if (edit_devid(eui, sizeof eui, &oldid, &newid)) {
        sp_log(SP_LOG_ERR, "disk selftest: EUI false positive FAIL");
        ++fails;
    }
    /* Leak check primitive: after the edits the old tokens are gone. */
    if (!bin_contains((const unsigned char*)"xx98TB7533K4FPyy", 16,
                      "98TB7533K4FP") ||
        bin_contains((const unsigned char*)"xx11TB9933M7GQyy", 16,
                     "98TB7533K4FP")) {
        sp_log(SP_LOG_ERR, "disk selftest: leak match FAIL");
        ++fails;
    }
    if (!fails)
        sp_log(SP_LOG_OK,
               "disk selftest: DEVICEMAP editors ok (SATA + NVMe layouts)");
    return fails == 0;
}
