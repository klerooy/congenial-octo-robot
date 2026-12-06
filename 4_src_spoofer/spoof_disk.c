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

/* Arm or disarm the kernel IOCTL_STORAGE_QUERY_PROPERTY hook.  The wire rule
 * carries the same-length original and replacement runs; the driver rewrites a
 * reply only when the original bytes are still present, so the call is
 * idempotent.  Returns 1 when the channel accepted the request. */
static int disk_kernel_apply(SP_CTX* c, int enable) {
    SP_RULE rules[SP_MAX_DISKS];
    SP_DISK_HDR hdr;
    SP_REP rep;
    unsigned i, n = 0;

    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "disk: kernel channel not answering - falling back to registry-only");
        return 0;
    }
    memset(&hdr, 0, sizeof hdr);
    memset(rules, 0, sizeof rules);

    if (enable) {
        if (!c->disk_scan_ok && !sp_disk_scan(c, c->verbose)) return 0;
        for (i = 0; i < c->disk.count && n < SP_MAX_DISKS; ++i) {
            SP_DISK_ID oldid = c->disk.rule[i].oldid;
            SP_DISK_ID newid = c->disk.rule[i].newid;
            SP_RULE* r = &rules[n];
            size_t sl, ml, rl;
            sl = strlen(oldid.serial); ml = strlen(oldid.model); rl = strlen(oldid.rev);
            if (sl >= sizeof r->old_serial || ml >= sizeof r->old_model ||
                rl >= sizeof r->old_rev) {
                sp_log(SP_LOG_WARN, "disk %u: identity too long for the kernel rule", i);
                continue;
            }
            r->serial_len = (uint32_t)sl;
            r->model_len  = (uint32_t)ml;
            r->rev_len    = (uint32_t)rl;
            memcpy(r->old_serial, oldid.serial, sl);
            memcpy(r->new_serial, newid.serial, sl);
            memcpy(r->old_model, oldid.model, ml);
            memcpy(r->new_model, newid.model, ml);
            memcpy(r->old_rev, oldid.rev, rl);
            memcpy(r->new_rev, newid.rev, rl);
            ++n;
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

int sp_disk_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    unsigned i, reg_hits = 0;

    if (restore) {
        unsigned drift = 0;
        int n;

        /* The physical descriptor hook is independent of the journal: disarm
         * it first so the real serial is visible again even on a machine whose
         * journal was lost. */
        if (sp_driver_ready()) (void)disk_kernel_apply(c, 0);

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