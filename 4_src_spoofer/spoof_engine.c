/* spoof_engine.c - orchestration. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Emergency brake for a bad kernel hook.  When this marker exists no action may
 * map or arm the driver, so the logon task cannot turn a hook bug into a
 * boot-crash loop.  The operator removes the file to resume. */
static int safe_stop_active(void) {
    char* p = sp_progdata_path("SAFE_STOP");
    int has = 0;
    if (p) { has = sp_exists(p); free(p); }
    return has;
}

void sp_engine_defaults(SP_CTX* c) {
    memset(c, 0, sizeof *c);
    /* The volume serial feeds EAC's volume probe and the desktop Unity device
     * id, so it is on by default.  The new serial is written to the boot
     * sector; the mounted volume keeps the old one until the next mount, which
     * is why the cycle ends with a reboot.  --no-volume keeps it off.
     *
     * The GPU vector is off by default on purpose.  DXGI and the PCI bus
     * report the adapter's real VendorId/DeviceId/SubSysId from the miniport,
     * not from the class-key strings this vector rewrites, so renaming a
     * 0x2D05 board to "RTX 4080 SUPER" leaves a name that cannot exist for
     * that device id.  That mismatch is a stronger signal than the model name
     * is worth, and the model name is not a per-machine identifier anyway
     * (millions of cards share it).  Use --gpu to opt in. */
    c->vectors = VEC_ALL & ~VEC_MACHINE_SID & ~VEC_GPU;
    c->volume[0] = 0;
}

int sp_engine_scan(SP_CTX* c) {
    c->errors = 0;
    sp_log(SP_LOG_INFO, "scan: vectors 0x%03x", c->vectors);
    if (c->vectors & VEC_DISK) sp_disk_scan(c, c->verbose);
    if (c->vectors & VEC_FIRMWARE) sp_smbios_scan(c, c->verbose);
    if (c->vectors & VEC_NIC) {
        int n = 0;
        (void)n;
        sp_log(SP_LOG_INFO, "nic: enumerated at apply time");
    }
    if (c->vectors & VEC_TPM) sp_tpm_scan(c, c->verbose);
    sp_log(SP_LOG_OK, "scan: done");
    return 1;
}

static int need_driver(SP_CTX* c) {
    return c->force_driver ||
           (c->vectors & (VEC_DISK | VEC_FIRMWARE | VEC_TPM)) != 0;
}

static int ensure_driver(SP_CTX* c, const char* what) {
    SP_REP rep;
    char exe[MAX_PATH];
    if (c->have_driver) return 1;
    if (c->no_driver) {
        sp_log(SP_LOG_WARN, "%s: --no-driver is set; the kernel driver is not "
                            "mapped", what);
        return 0;
    }
    if (sp_chan_probe(600, &rep)) {
        if (rep.status < 0)
            sp_log(SP_LOG_ERR, "%s: driver answered but refused the caller "
                               "(0x%08X) - run elevated", what, (unsigned)rep.status);
        else if (rep.reserved != SP_PROTO)
            sp_log(SP_LOG_ERR, "%s: an older driver image is still mapped "
                               "(protocol 0x%08X, this build needs 0x%08X); "
                               "reboot, then restore --force and apply",
                    what, rep.reserved, SP_PROTO);
        else {
            c->have_driver = 1;
            return 1;
        }
        return 0;
    }
    GetModuleFileNameA(NULL, exe, sizeof exe);
    {
        char* slash = strrchr(exe, '\\');
        if (slash) *slash = 0;
    }
    if (sp_driver_load(exe, c->verbose)) {
        c->have_driver = 1;
        return 1;
    }
    sp_log(SP_LOG_ERR, "%s: kernel driver is not available", what);
    return 0;
}

int sp_engine_apply(SP_CTX* c) {
    int ok = 1;

    c->errors = 0;
    if (!c->dry_run && safe_stop_active()) {
        sp_log(SP_LOG_ERR, "apply: SAFE_STOP is present - kernel driver disabled; "
                           "remove C:\\ProgramData\\RRSpoof\\SAFE_STOP to resume");
        return 0;
    }
    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "apply: run this from an elevated prompt");
        return 0;
    }
    if (!c->dry_run) {
        /* Applying twice would journal values that are already spoofed, and a
         * later restore would then put those spoofed values back instead of the
         * hardware originals.  One journal per vector, one apply at a time;
         * --force is a restore switch and does not bypass this. */
        struct { unsigned bit, jv; const char* name; } v[] = {
            { VEC_DISK, JV_DISK, "disk" },
            { VEC_FIRMWARE, JV_SMBIOS, "firmware" },
            { VEC_BIOSREG, JV_BIOSREG, "bios-registry" },
            { VEC_NIC, JV_NIC, "nic" },
            { VEC_GPU, JV_GPU, "gpu" },
            { VEC_MONITOR, JV_MONITOR, "monitor" },
            { VEC_WINID, JV_WINID, "winid" },
            { VEC_VOLUME, JV_VOLUME, "volume" },
            { VEC_TPM, JV_TPM, "tpm" }
        };
        unsigned i;
        for (i = 0; i < sizeof v / sizeof v[0]; ++i) {
            if ((c->vectors & v[i].bit) && sp_journal_exists(v[i].jv)) {
                sp_log(SP_LOG_ERR,
                       "apply: %s is already applied; run restore first",
                       v[i].name);
                return 0;
            }
        }
    }
    if (need_driver(c) && !c->dry_run && !ensure_driver(c, "apply")) {
        /* A registry-only pass while a driver-backed vector is selected would
         * leave a half-spoofed machine: changed MachineGuid/MAC/model strings
         * next to the real disk serial and SMBIOS UUID.  That is both useless
         * for a hardware ban and easier to flag than either state on its own,
         * so refuse the whole apply instead of writing part of it. */
        sp_log(SP_LOG_ERR,
               "apply: aborting before any change - the kernel driver is "
               "required (selected vector or --driver)");
        c->errors++;
        return 0;
    }

    sp_log(SP_LOG_INFO, "apply: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d monitor=%d winid=%d volume=%d tpm=%d",
           !!(c->vectors & VEC_DISK), !!(c->vectors & VEC_FIRMWARE),
           !!(c->vectors & VEC_BIOSREG), !!(c->vectors & VEC_NIC),
           !!(c->vectors & VEC_GPU), !!(c->vectors & VEC_MONITOR),
           !!(c->vectors & VEC_WINID), !!(c->vectors & VEC_VOLUME),
           !!(c->vectors & VEC_TPM));

    if ((c->vectors & VEC_DISK) && !sp_disk_apply(c, 0)) ok = 0;
    if (c->vectors & VEC_FIRMWARE) {
        if (!sp_smbios_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_BIOSREG) {
        if (!sp_biosreg_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_NIC) {
        if (!sp_nic_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_GPU) {
        if (!sp_gpu_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_MONITOR) {
        if (!sp_monitor_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_WINID) {
        if (!sp_winid_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_VOLUME) {
        /* An auto-selected volume is best effort: the system volume cannot be
         * locked while Windows is running, and that must not fail the rest of
         * the apply.  An explicitly selected drive is reported as an error. */
        if (!sp_volume_apply(c, 0)) {
            if (c->volume[0]) ok = 0;
            else sp_log(SP_LOG_WARN, "volume: skipped (no lockable fixed NTFS volume)");
        }
    }
    if (c->vectors & VEC_TPM) {
        if (!sp_tpm_apply(c, 0)) ok = 0;
    }

    if (ok) sp_log(SP_LOG_OK, "apply: done%s", c->dry_run ? " (dry run)" : "");
    else sp_log(SP_LOG_ERR, "apply: finished with errors");
    return ok;
}

/* One row per vector that has both a selection bit and a journal.  The order
 * matches apply so a report reads in the same sequence as the change list. */
typedef struct {
    unsigned bit, jv;
    const char* name;
    int (*verify)(SP_CTX*);
} SP_VEC_ROW;

static const SP_VEC_ROW g_vec_rows[] = {
    { VEC_DISK,     JV_DISK,     "disk",     sp_disk_verify     },
    { VEC_FIRMWARE, JV_SMBIOS,   "firmware", sp_smbios_verify   },
    { VEC_BIOSREG,  JV_BIOSREG,  "bios-registry", sp_biosreg_verify },
    { VEC_NIC,      JV_NIC,      "nic",      sp_nic_verify      },
    { VEC_GPU,      JV_GPU,      "gpu",      sp_gpu_verify      },
    { VEC_MONITOR,  JV_MONITOR,  "monitor",  sp_monitor_verify  },
    { VEC_WINID,    JV_WINID,    "winid",    sp_winid_verify    },
    { VEC_VOLUME,   JV_VOLUME,   "volume",   sp_volume_verify   },
    { VEC_TPM,      JV_TPM,      "tpm",      sp_tpm_verify      }
};

/* Returns 1 only when every selected vector has a journal and the journal
 * agrees with the live machine.  A vector that was never applied is a failure,
 * not "nothing to do": a caller that is about to launch the game must not read
 * success from an empty journal. */
int sp_engine_verify(SP_CTX* c) {
    unsigned i;
    int bad = 0;
    c->errors = 0;
    for (i = 0; i < sizeof g_vec_rows / sizeof g_vec_rows[0]; ++i) {
        const SP_VEC_ROW* v = &g_vec_rows[i];
        if (!(c->vectors & v->bit)) continue;
        if (!sp_journal_exists(v->jv)) {
            sp_log(SP_LOG_WARN, "%s: not applied (no journal)", v->name);
            ++bad;
            continue;
        }
        if (v->verify(c)) ++bad;
    }
    c->errors = bad;
    return bad == 0;
}

/* Post-reboot entry point.  The mapped driver, the SMBIOS table patch and the
 * live disk/TPM rewrites are gone after a restart while the journals and the
 * registry mirrors remain; this settles the old journals and builds a fresh,
 * complete identity in one pass.  Used by the logon task and by the launcher. */
int sp_engine_cycle(SP_CTX* c) {
    if (!c->dry_run && safe_stop_active()) {
        sp_log(SP_LOG_ERR, "cycle: SAFE_STOP is present - refusing to arm kernel "
                           "hooks; remove C:\\ProgramData\\RRSpoof\\SAFE_STOP to resume");
        return 0;
    }
    if (c->dry_run) {
        /* Preview only: restore reports the journals it would revert, apply
         * prints the values it would write, and preflight is skipped because
         * it would only describe the untouched machine. */
        sp_log(SP_LOG_INFO, "cycle: dry run - nothing is written");
        if (!sp_engine_restore(c)) return 0;
        if (!sp_engine_apply(c)) return 0;
        return 1;
    }
    c->force = 1;
    {
        int ok = sp_engine_restore(c);
        c->force = 0;
        if (!ok)
            sp_log(SP_LOG_WARN, "cycle: restore reported problems; applying a new identity anyway");
    }
    if (!sp_engine_apply(c)) return 0;
    return sp_engine_preflight(c);
}

/* Read-only gate for the launcher: tells the operator, in one line, whether
 * the machine the game is about to see is fully spoofed. */
int sp_engine_preflight(SP_CTX* c) {
    int bad = 0;
    sp_log(SP_LOG_INFO, "preflight: vectors 0x%03x", c->vectors);
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "preflight: not elevated - registry and driver checks are incomplete");
        ++bad;
    }
    if (need_driver(c)) {
        if (!sp_driver_ready()) {
            if (c->vectors & (VEC_DISK | VEC_FIRMWARE | VEC_TPM))
                sp_log(SP_LOG_ERR,
                       "preflight: kernel driver is NOT mapped - disk serial, "
                       "SMBIOS UUID and TPM are the real ones");
            else
                sp_log(SP_LOG_ERR,
                       "preflight: kernel driver is NOT mapped (--driver was "
                       "requested)");
            ++bad;
        } else {
            sp_log(SP_LOG_OK, "preflight: kernel driver is mapped");
        }
    }
    (void)sp_engine_verify(c);
    bad += c->errors;
    if (bad) {
        sp_log(SP_LOG_ERR, "preflight: NOT READY (%d problem(s)) - do not launch the game", bad);
        return 0;
    }
    sp_log(SP_LOG_OK, "preflight: READY - every selected vector matches its journal");
    return 1;
}

/* Recovery entry point for a contaminated journal.  Repair does not trust the
 * journal: it rebuilds what the hardware still publishes and says plainly what
 * cannot be rebuilt.  Used after a restore put spoofed strings back because the
 * journal's "original" had itself been recorded from a spoofed state. */
int sp_engine_repair(SP_CTX* c) {
    int ok = 1;
    c->errors = 0;
    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "repair: run this from an elevated prompt");
        return 0;
    }
    sp_log(SP_LOG_INFO, "repair: rebuilding identity from the hardware");
    if (sp_gpu_repair(c)) {
        if (!c->dry_run) {
            sp_journal_remove(JV_GPU);
            sp_log(SP_LOG_INFO, "repair: gpu journal dropped (its originals are suspect)");
        }
    } else {
        sp_log(SP_LOG_WARN, "repair: gpu name could not be rebuilt");
        ok = 0;
    }
    sp_log(SP_LOG_INFO,
           "repair: disk serial, SMBIOS and live TPM are patched in memory by "
           "the driver; reboot to clear them");
    sp_log(SP_LOG_INFO,
           "repair: MachineGuid, ProductId, InstallDate and the volume serial "
           "cannot be derived from hardware - restore them from a backup");
    return ok;
}

int sp_engine_restore(SP_CTX* c) {
    static const struct { unsigned jv; const char* name; } rows[] = {
        { JV_DISK, "disk" }, { JV_SMBIOS, "firmware" },
        { JV_BIOSREG, "bios-registry" }, { JV_NIC, "nic" },
        { JV_GPU, "gpu" }, { JV_MONITOR, "monitor" },
        { JV_WINID, "winid" }, { JV_VOLUME, "volume" },
        { JV_TPM, "tpm" }
    };
    unsigned i, pending = 0;
    c->errors = 0;
    if (!c->dry_run && safe_stop_active()) {
        sp_log(SP_LOG_ERR, "restore: SAFE_STOP is present - the kernel driver will "
                           "not be loaded; remove C:\\ProgramData\\RRSpoof\\SAFE_STOP to resume");
        return 0;
    }
    if (c->dry_run) {
        for (i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
            if (!sp_journal_exists(rows[i].jv)) continue;
            sp_log(SP_LOG_INFO, "restore: %s journal would be reverted", rows[i].name);
            ++pending;
        }
        sp_log(SP_LOG_OK, "restore: dry run - %u journal(s) left untouched", pending);
        return 1;
    }
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "restore: run this from an elevated prompt");
        return 0;
    }
    /* Restore is driven by the journals that exist, not by the current mask. */
    if (sp_journal_exists(JV_SMBIOS) || sp_journal_exists(JV_DISK) ||
        sp_journal_exists(JV_TPM)) {
        if (!ensure_driver(c, "restore"))
            sp_log(SP_LOG_WARN, "restore: kernel-backed vectors will only be "
                                "restored on the registry side");
    }
    if (sp_journal_exists(JV_TPM)) sp_tpm_apply(c, 1);
    if (sp_journal_exists(JV_VOLUME)) sp_volume_apply(c, 1);
    if (sp_journal_exists(JV_WINID)) sp_winid_apply(c, 1);
    if (sp_journal_exists(JV_MONITOR)) sp_monitor_apply(c, 1);
    if (sp_journal_exists(JV_GPU)) sp_gpu_apply(c, 1);
    if (sp_journal_exists(JV_NIC)) sp_nic_apply(c, 1);
    if (sp_journal_exists(JV_BIOSREG)) sp_biosreg_apply(c, 1);
    if (sp_journal_exists(JV_SMBIOS)) sp_smbios_apply(c, 1);
    if (sp_journal_exists(JV_DISK)) sp_disk_apply(c, 1);
    sp_log(SP_LOG_OK, "restore: done");
    return 1;
}

int sp_engine_selftest(void) {
    int ok = 1;
    char a[40], b[40];

    sp_log(SP_LOG_INFO, "selftest: primitives");
    if (!sp_is_admin())
        sp_log(SP_LOG_WARN, "selftest: not elevated (device vectors cannot apply)");
    sp_guid(a);
    sp_guid(b);
    if (strcmp(a, b) == 0 || strlen(a) != 36) { sp_log(SP_LOG_ERR, "guid: FAIL"); ok = 0; }
    else sp_log(SP_LOG_OK, "guid: ok");
    if (a[14] != '4') { sp_log(SP_LOG_ERR, "guid version: FAIL"); ok = 0; }

    {
        char mac[13];
        sp_mac(mac);
        if (strlen(mac) != 12) { sp_log(SP_LOG_ERR, "mac: FAIL"); ok = 0; }
        else sp_log(SP_LOG_OK, "mac: ok (%s)", mac);
    }
    if (!sp_smbios_selftest()) ok = 0;

    sp_log(SP_LOG_INFO, "selftest: journal roundtrip");
    {
        sp_journal* j = sp_journal_begin(99);
        const char* path = "SOFTWARE\\RRSpoof\\Selftest";
        unsigned char oldv[4] = { 1, 2, 3, 4 };
        unsigned char newv[4] = { 5, 6, 7, 8 };
        if (j) {
            sp_journal_reg(j, path, "v", REG_DWORD, oldv, 4, 0, newv, 4);
            sp_journal_commit(j);
            sp_journal_close(j);
        }
        {
            sp_journal* r = sp_journal_open(99);
            if (!r) { sp_log(SP_LOG_ERR, "journal: FAIL (open)"); ok = 0; }
            else {
                unsigned kind;
                char* name;
                DWORD type, ol, nl;
                unsigned char *ov, *nv;
                int absent, got = 0;
                while (sp_journal_next(r, &kind, &name, &type, &ov, &ol, &absent,
                                      &nv, &nl)) {
                    if (kind == SP_JK_REG && nl == 4 && memcmp(nv, newv, 4) == 0)
                        got = 1;
                }
                sp_journal_close(r);
                if (!got) { sp_log(SP_LOG_ERR, "journal: FAIL (readback)"); ok = 0; }
                else sp_log(SP_LOG_OK, "journal: ok");
            }
            sp_journal_remove(99);
        }
    }
    sp_log(ok ? SP_LOG_OK : SP_LOG_ERR, "selftest: %s", ok ? "PASS" : "FAIL");
    return ok;
}
