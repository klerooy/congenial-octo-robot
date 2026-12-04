/* spoof_engine.c - orchestration for the driverless build. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void sp_engine_defaults(SP_CTX* c) {
    memset(c, 0, sizeof *c);
    /* Every default vector is registry/file/boot-sector based.  GPU stays
     * opt-in because renaming the adapter while the real PCI VendorId and
     * DeviceId stay visible is a mismatch signal.  TPM is skipped at apply
     * time when the firmware exposes no TPM at all. */
    c->vectors = VEC_ALL & ~VEC_MACHINE_SID & ~VEC_GPU;
    c->volume[0] = 0;
    c->no_driver = 1;              /* always driverless */
}

int sp_engine_scan(SP_CTX* c) {
    char host[256] = "";
    DWORD host_len = sizeof host;

    c->errors = 0;
    sp_log(SP_LOG_INFO, "scan: vectors 0x%04x (driverless)", c->vectors);
    if (c->vectors & VEC_DISK) sp_disk_scan(c, c->verbose);
    if (c->vectors & VEC_FIRMWARE) sp_smbios_scan(c, c->verbose);
    if (c->vectors & VEC_NIC)
        sp_log(SP_LOG_INFO, "nic: enumerated at apply time");
    if (c->vectors & VEC_TPM) sp_tpm_scan(c, c->verbose);
    if (c->vectors & VEC_EXTRA)
        sp_log(SP_LOG_INFO, "extra: registry fingerprints read at apply time");
    if (c->vectors & VEC_TRACES)
        sp_log(SP_LOG_INFO, "traces: game identity files cleaned at apply time");
    if (c->vectors & VEC_HOSTNAME) {
        GetComputerNameA(host, &host_len);
        sp_log(SP_LOG_INFO, "hostname: \"%s\"", host[0] ? host : "(unknown)");
    }
    sp_log(SP_LOG_OK, "scan: done");
    return 1;
}

int sp_engine_apply(SP_CTX* c) {
    int ok = 1;

    c->errors = 0;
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
            { VEC_TPM, JV_TPM, "tpm" },
            { VEC_EXTRA, JV_EXTRA, "extra" },
            { VEC_HOSTNAME, JV_HOSTNAME, "hostname" }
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

    sp_log(SP_LOG_INFO,
           "apply: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d monitor=%d "
           "winid=%d volume=%d tpm=%d extra=%d traces=%d hostname=%d "
           "(driverless)",
           !!(c->vectors & VEC_DISK), !!(c->vectors & VEC_FIRMWARE),
           !!(c->vectors & VEC_BIOSREG), !!(c->vectors & VEC_NIC),
           !!(c->vectors & VEC_GPU), !!(c->vectors & VEC_MONITOR),
           !!(c->vectors & VEC_WINID), !!(c->vectors & VEC_VOLUME),
           !!(c->vectors & VEC_TPM), !!(c->vectors & VEC_EXTRA),
           !!(c->vectors & VEC_TRACES), !!(c->vectors & VEC_HOSTNAME));

    /* TRACES FIRST: the game reads its cached device id from disk before it
     * computes any hardware hash.  Cleaning that file after the registry pass
     * would leave a window where the old id is still authoritative. */
    if (c->vectors & VEC_TRACES) {
        if (!sp_traces_apply(c, 0)) ok = 0;
    }

    if ((c->vectors & VEC_DISK) && !sp_disk_apply(c, 0)) ok = 0;
    /* Firmware writes the mssmbios cache first; the BIOS mirror vector then
     * reads that cache and journals its own registry values.  This ordering is
     * what keeps the two views from fighting over the same strings. */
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
    if (c->vectors & VEC_EXTRA) {
        if (!sp_extra_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_HOSTNAME) {
        if (!sp_hostname_apply(c, 0)) ok = 0;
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
    { VEC_DISK,     JV_DISK,     "disk",          sp_disk_verify     },
    { VEC_FIRMWARE, JV_SMBIOS,   "firmware",      sp_smbios_verify   },
    { VEC_BIOSREG,  JV_BIOSREG,  "bios-registry", sp_biosreg_verify  },
    { VEC_NIC,      JV_NIC,      "nic",           sp_nic_verify      },
    { VEC_GPU,      JV_GPU,      "gpu",           sp_gpu_verify      },
    { VEC_MONITOR,  JV_MONITOR,  "monitor",       sp_monitor_verify  },
    { VEC_WINID,    JV_WINID,    "winid",         sp_winid_verify    },
    { VEC_VOLUME,   JV_VOLUME,   "volume",        sp_volume_verify   },
    { VEC_TPM,      JV_TPM,      "tpm",           sp_tpm_verify      },
    { VEC_EXTRA,    JV_EXTRA,    "extra",         sp_extra_verify    },
    { VEC_TRACES,   JV_TRACES,   "traces",        sp_traces_verify   },
    { VEC_HOSTNAME, JV_HOSTNAME, "hostname",      sp_hostname_verify }
};

/* Returns 1 only when every selected vector has a journal and the journal
 * agrees with the live machine.  Traces are deletions and have no journal;
 * an absent TPM and an extra vector with no optional keys are reported as
 * skipped, not as failures. */
int sp_engine_verify(SP_CTX* c) {
    unsigned i;
    int bad = 0;
    c->errors = 0;
    for (i = 0; i < sizeof g_vec_rows / sizeof g_vec_rows[0]; ++i) {
        const SP_VEC_ROW* v = &g_vec_rows[i];
        if (!(c->vectors & v->bit)) continue;
        if (v->bit == VEC_TRACES) {
            if (v->verify(c)) ++bad;
            continue;
        }
        if (v->bit == VEC_TPM && !sp_journal_exists(JV_TPM) &&
            !sp_tpm_present()) {
            sp_log(SP_LOG_INFO, "tpm: absent (disabled in firmware) - skipped");
            continue;
        }
        if (v->bit == VEC_EXTRA && !sp_journal_exists(JV_EXTRA)) {
            sp_log(SP_LOG_INFO, "extra: no optional registry keys - skipped");
            continue;
        }
        if (v->bit == VEC_BIOSREG && !sp_journal_exists(JV_BIOSREG)) {
            /* The mirror is written only where it differs from the SMBIOS
             * cache.  No journal means the two already agreed; the firmware
             * vector is the one that carries the identity in that case. */
            sp_log(SP_LOG_INFO, "bios-registry: already in sync - skipped");
            continue;
        }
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

/* Post-reboot entry point.  The registry mirrors and journals survive a
 * restart; the mssmbios cache may be rebuilt from firmware, so this settles the
 * old journals and writes a fresh identity in one pass.  Used by the logon task
 * and by the launcher. */
int sp_engine_cycle(SP_CTX* c) {
    unsigned saved_vectors = c->vectors;
    int keep_hostname = sp_journal_exists(JV_HOSTNAME);

    /* A hostname is persistent: the registry value survives a reboot and the
     * active name catches up on the next boot.  Rotating it again in every
     * logon cycle would always leave preflight waiting for another reboot, so
     * keep an already-applied name and re-apply only the volatile vectors. */
    if (keep_hostname) {
        c->keep_hostname = 1;
        c->vectors &= ~VEC_HOSTNAME;
        sp_log(SP_LOG_INFO,
               "cycle: hostname already applied - keeping the active name");
    }

    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "cycle: dry run - nothing is written");
        if (!sp_engine_restore(c)) {
            c->vectors = saved_vectors;
            c->keep_hostname = 0;
            return 0;
        }
        if (!sp_engine_apply(c)) {
            c->vectors = saved_vectors;
            c->keep_hostname = 0;
            return 0;
        }
        c->vectors = saved_vectors;
        c->keep_hostname = 0;
        return 1;
    }
    c->force = 1;
    {
        int ok = sp_engine_restore(c);
        c->force = 0;
        if (!ok) {
            c->vectors = saved_vectors;
            c->keep_hostname = 0;
            sp_log(SP_LOG_ERR,
                   "cycle: restore failed - not applying over the existing journals");
            return 0;
        }
    }
    if (!sp_engine_apply(c)) {
        c->vectors = saved_vectors;
        c->keep_hostname = 0;
        return 0;
    }
    c->vectors = saved_vectors;
    c->keep_hostname = 0;
    return sp_engine_preflight(c);
}

/* Read-only gate for the launcher: tells the operator, in one line, whether
 * the machine the game is about to see is fully spoofed. */
int sp_engine_preflight(SP_CTX* c) {
    int bad = 0;
    sp_log(SP_LOG_INFO, "preflight: vectors 0x%04x (driverless)", c->vectors);
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "preflight: not elevated - registry checks are incomplete");
        ++bad;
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
 * journal: it rebuilds the GPU name from the adapter's own string. */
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
           "repair: driverless build - the mssmbios cache and the BIOS mirror "
           "are rebuilt by the next apply; MachineGuid, ProductId, InstallDate "
           "and the volume serial cannot be derived from hardware, so restore "
           "them from a backup");
    return ok;
}

int sp_engine_restore(SP_CTX* c) {
    static const struct { unsigned jv; const char* name; } rows[] = {
        { JV_DISK, "disk" }, { JV_SMBIOS, "firmware" },
        { JV_BIOSREG, "bios-registry" }, { JV_NIC, "nic" },
        { JV_GPU, "gpu" }, { JV_MONITOR, "monitor" },
        { JV_WINID, "winid" }, { JV_VOLUME, "volume" },
        { JV_TPM, "tpm" }, { JV_EXTRA, "extra" },
        { JV_HOSTNAME, "hostname" }
    };
    unsigned i, pending = 0;
    c->errors = 0;
    if (c->dry_run) {
        for (i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
            if (!sp_journal_exists(rows[i].jv)) continue;
            if (c->keep_hostname && rows[i].jv == JV_HOSTNAME) {
                sp_log(SP_LOG_INFO,
                       "restore: hostname journal kept (already active)");
                continue;
            }
            sp_log(SP_LOG_INFO, "restore: %s journal would be reverted", rows[i].name);
            ++pending;
        }
        sp_log(SP_LOG_INFO, "restore: traces were deleted at apply time and cannot be restored");
        sp_log(SP_LOG_OK, "restore: dry run - %u journal(s) left untouched", pending);
        return 1;
    }
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "restore: run this from an elevated prompt");
        return 0;
    }
    /* Restore is driven by the journals that exist, not by the current mask.
     * A failed vector keeps its journal so the operator can retry. */
    {
        int bad = 0;
        if (sp_journal_exists(JV_TPM) && !sp_tpm_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_EXTRA) && !sp_extra_apply(c, 1)) ++bad;
        if (!c->keep_hostname && sp_journal_exists(JV_HOSTNAME) &&
            !sp_hostname_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_VOLUME) && !sp_volume_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_WINID) && !sp_winid_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_MONITOR) && !sp_monitor_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_GPU) && !sp_gpu_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_NIC) && !sp_nic_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_BIOSREG) && !sp_biosreg_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_SMBIOS) && !sp_smbios_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_DISK) && !sp_disk_apply(c, 1)) ++bad;
        if (bad) {
            sp_log(SP_LOG_ERR, "restore: %d vector(s) failed; journal(s) kept", bad);
            return 0;
        }
    }
    sp_log(SP_LOG_OK, "restore: done");
    return 1;
}

int sp_engine_selftest(void) {
    int ok = 1;
    char a[40], b[40];

    sp_log(SP_LOG_INFO, "selftest: primitives");
    if (!sp_is_admin())
        sp_log(SP_LOG_WARN, "selftest: not elevated (registry vectors cannot apply)");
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
            sp_journal_abort(j);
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
