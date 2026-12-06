/* spoof_engine.c - orchestration for the kernel-level build. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>


void sp_engine_defaults(SP_CTX* c) {
    memset(c, 0, sizeof *c);
    /* Kernel-level by default: the image is loaded through the byovd stage so
     * the physical SMBIOS table, the disk descriptor and the TPM reply carry
     * the same values as the registry.  GPU stays opt-in because renaming the
     * adapter while the real PCI VendorId/DeviceId remain visible is a
     * mismatch; machine SID is not implemented.  TPM is skipped at apply time
     * when the firmware exposes no TPM at all.  GPT and PnP are opt-in: both
     * touch storage metadata that a failed write can make harder to recover
     * than a registry value. */
    c->vectors = VEC_ALL & ~VEC_MACHINE_SID & ~VEC_GPU & ~VEC_GPT & ~VEC_PNP;
    c->kernel = 1;
    c->no_driver = 0;
    /* Skip the ProcessorNameString mirror: it is the one vector the kernel
     * image cannot cover (CPUID is not hooked), so writing it would leave a
     * CPUID-vs-registry mismatch.  `--stealth` is kept for compatibility and
     * still means "skip the CPU mirror". */
    c->stealth = 1;
    c->volume[0] = 0;
    /* Park is sticky: once `apply --park` has unloaded the image, every later
     * process (autostart `cycle`, preflight, GUI) must expect no kernel hooks
     * instead of trying to load or demand them.  --no-park clears the marker. */
    c->park = sp_park_mode_get();
}

int sp_engine_scan(SP_CTX* c) {
    char host[256] = "";
    DWORD host_len = sizeof host;

    c->errors = 0;
    sp_log(SP_LOG_INFO, "scan: vectors 0x%04x (%s)", c->vectors,
           c->kernel ? "kernel" : "registry-only");
    if (c->vectors & VEC_DISK) sp_disk_scan(c, c->verbose);
    if (c->vectors & VEC_FIRMWARE) sp_smbios_scan(c, c->verbose);
    if (c->vectors & VEC_NIC)
        sp_log(SP_LOG_INFO, "nic: enumerated at apply time");
    if (c->vectors & VEC_TPM) sp_tpm_scan(c, c->verbose);
    if (c->vectors & VEC_EXTRA)
        sp_log(SP_LOG_INFO, "extra: registry fingerprints read at apply time");
    if (c->vectors & VEC_TRACES)
        sp_log(SP_LOG_INFO, "traces: game identity files cleaned at apply time");
    if (c->vectors & VEC_GAMEIDS)
        sp_log(SP_LOG_INFO,
               "gameids: Sentry/Unity/EOS identity caches reset at apply time");
    if (c->vectors & VEC_GPT) sp_gpt_residual_report();
    if (c->vectors & VEC_PNP) sp_pnp_residual_report();
    if (c->vectors & VEC_HOSTNAME) {
        GetComputerNameA(host, &host_len);
        sp_log(SP_LOG_INFO, "hostname: \"%s\"", host[0] ? host : "(unknown)");
    }
    sp_log(SP_LOG_OK, "scan: done");
    return 1;
}

/* True when at least one journal proves the hardware identity is spoofed, so
 * "the Unity id equals the saved baseline" means a stale provider is still
 * serving the banned id, not that no apply has run. */
static int identity_journals_active(void) {
    /* Only these two journals can change a component of the Unity hash:
     * firmware patches the board/BIOS serials, winid patches ProductId, which
     * is what Win32_OperatingSystem.SerialNumber reports.  A NIC or BIOSREG
     * journal alone leaves the hash intact by design. */
    return sp_journal_exists(JV_SMBIOS) || sp_journal_exists(JV_WINID);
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
            { VEC_HOSTNAME, JV_HOSTNAME, "hostname" },
            { VEC_GPT, JV_GPT, "gpt" },
            { VEC_PNP, JV_PNP, "pnp" }
        };
        unsigned i;
        for (i = 0; i < sizeof v / sizeof v[0]; ++i) {
            if (!(c->vectors & v[i].bit)) continue;
            /* A TPM that was disabled in firmware can leave a journal from an
             * earlier run.  That cache is no longer live, so it must not block
             * a fresh apply; sp_tpm_apply reverts it and skips the vector. */
            if (v[i].bit == VEC_TPM && !sp_tpm_present()) continue;
            if (sp_journal_exists(v[i].jv)) {
                sp_log(SP_LOG_ERR,
                       "apply: %s is already applied; run restore first",
                       v[i].name);
                return 0;
            }
        }
    }

    /* --new-id drops the persistent seed (and the files naming the previous
     * fake id) before anything is generated.  The guard above guarantees no
     * journal needs those files to restore the real originals. */
    if (c->new_id && !c->dry_run) {
        if (!sp_id_rotate() || !sp_unity_baseline_clear() ||
            !sp_gameids_marker_clear()) {
            sp_log(SP_LOG_ERR,
                   "apply: --new-id could not remove id.dat and the previous "
                   "identity markers; refusing to reuse the burned seed");
            return 0;
        }
        sp_log(SP_LOG_OK,
               "apply: identity seed rotated; the next fake identity is new");
    }

    /* Record the Unity id before the driver loads or any hardware edit runs.
     * The game sends this hash to its backend, so a later preflight can prove
     * that the id it was banned under is no longer live instead of trusting
     * the vector list. */
    if (!c->dry_run && (c->vectors & (VEC_FIRMWARE | VEC_WINID))) {
        if (!sp_unity_baseline_save()) {
            sp_log(SP_LOG_ERR,
                   "apply: cannot record the pre-apply Unity id - refusing to "
                   "change the hardware without a baseline to verify against");
            return 0;
        }
    }

    /* Load the kernel image only after the guard above has accepted the run,
     * so a refused apply never leaves a resident driver behind. */
    if (c->kernel && !c->dry_run) {
        char dir[MAX_PATH];
        sp_exe_dir(dir, sizeof dir);
        if (!sp_driver_load(dir, c->verbose, c->park)) {
            sp_log(SP_LOG_ERR,
                   "apply: --kernel requested but the kernel image did not load");
            return 0;
        }
    }

    sp_log(SP_LOG_INFO,
           "apply: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d monitor=%d "
           "winid=%d volume=%d tpm=%d extra=%d traces=%d gameids=%d "
           "hostname=%d (%s)",
           !!(c->vectors & VEC_DISK), !!(c->vectors & VEC_FIRMWARE),
           !!(c->vectors & VEC_BIOSREG), !!(c->vectors & VEC_NIC),
           !!(c->vectors & VEC_GPU), !!(c->vectors & VEC_MONITOR),
           !!(c->vectors & VEC_WINID), !!(c->vectors & VEC_VOLUME),
           !!(c->vectors & VEC_TPM), !!(c->vectors & VEC_EXTRA),
           !!(c->vectors & VEC_TRACES), !!(c->vectors & VEC_GAMEIDS),
           !!(c->vectors & VEC_HOSTNAME),
           c->kernel ? "kernel" : "registry-only");

    {
        /* The kernel hook makes disk, firmware, BIOS mirror and TPM agree with
         * the hardware.  GPU is never covered by the driver, so it stays a
         * mismatch vector in both modes. */
        unsigned mism = VEC_GPU;
        if (!c->kernel)
            mism |= VEC_DISK | VEC_FIRMWARE | VEC_TPM | VEC_BIOSREG;
        if (c->vectors & mism) {
            sp_log(SP_LOG_WARN,
                   "apply: selected vectors create registry-vs-hardware mismatches "
                   "that EAC can flag; run `consistency` or drop --no-driver");
        }
    }

    /* TRACES FIRST: the game reads its cached device id from disk before it
     * computes any hardware hash.  Cleaning that file after the registry pass
     * would leave a window where the old id is still authoritative. */
    if (c->vectors & VEC_TRACES) {
        if (!sp_traces_apply(c, 0)) ok = 0;
    }
    /* After the deletions, so traces does not wipe the rotated Kefir values a
     * moment later; before launch, so the queued Sentry event that still names
     * the pre-spoof Unity id never reaches the backend. */
    if (c->vectors & VEC_GAMEIDS) {
        if (!sp_gameids_apply(c, 0)) ok = 0;
    }

    if ((c->vectors & VEC_DISK) && !sp_disk_apply(c, 0)) ok = 0;
    /* PnP reuses the replacement model sp_disk_apply just generated; running
     * it before the disk vector would rewrite the bus description from a stale
     * plan, so keep it here. */
    if ((c->vectors & VEC_PNP) && !sp_pnp_apply(c, 0)) ok = 0;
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
    if ((c->vectors & VEC_GPT) && !sp_gpt_apply(c, 0)) ok = 0;
    if (c->vectors & VEC_EXTRA) {
        if (!sp_extra_apply(c, 0)) ok = 0;
    }
    if (c->vectors & VEC_HOSTNAME) {
        if (!sp_hostname_apply(c, 0)) ok = 0;
    }

    /* WMI providers keep a copy of the SMBIOS strings for the lifetime of the
     * provider host.  If the game starts before that host is recycled, Unity
     * reads the pre-spoof model/serial through WMI even though every registry
     * value is already rewritten. */
    if (ok && !c->dry_run) {
        if (!sp_refresh_wmi())
            sp_log(SP_LOG_WARN,
                   "apply: WMI provider hosts could not be restarted; WMI may "
                   "still report the pre-spoof identity");
    }

    /* Kernel mode promises that the registry and the hardware say the same
     * thing.  Verify it here instead of leaving it to a later preflight: a
     * remaining mismatch means the hook missed a vector and EAC can still see
     * the difference. */
    if (ok && c->kernel && !c->dry_run) {
        int mismatch = sp_engine_consistency_report(c);
        if (mismatch) {
            sp_log(SP_LOG_ERR,
                   "apply: %d registry/hardware mismatch(es) remain after the "
                   "kernel pass - do not launch the game",
                   mismatch);
            ok = 0;
        }
    }

    /* Park only after every vector and the consistency pass, while the hooks
     * are still available.  The module disappears from PsLoadedModuleList, so
     * EAC no longer has a staged image to name; the disk identity survives in
     * the pool-memory patch written by OP_DISK_RAM, while TPM replies become
     * real again (the registry/on-disk values stay spoofed). */
    if (c->park && !c->dry_run) {
        if (sp_driver_park()) {
            sp_log(SP_LOG_OK,
                   "apply: kernel image parked - no staged module remains; disk "
                   "descriptor keeps the cached-instance identity, registry and "
                   "on-disk values stay spoofed");
        } else {
            sp_log(SP_LOG_ERR,
                   "apply: park failed - the staged image is still mapped; use %s "
                   "before launching the game",
                   sp_fast_startup()
                       ? "Restart (Fast Startup preserves the kernel across "
                         "Shutdown)"
                       : "a reboot");
            ok = 0;
        }
        /* The hook is gone now, so this read reflects only the cached-instance
         * patch.  A drive that still answers with the original serial is the
         * identity the game would submit at launch. */
        if (ok && c->kernel && (c->vectors & VEC_DISK) &&
            sp_disk_park_report() > 0) {
            sp_log(SP_LOG_ERR,
                   "apply: park left a real disk descriptor exposed - do not "
                   "launch the game");
            ok = 0;
        }
    }

    /* The whole point of the hardware pass is to stop presenting the id the
     * account was banned under.  Compare against the baseline recorded before
     * the first edit; an unchanged hash means WMI is still reporting an old
     * serial and launching now would burn the next account too. */
    if (ok && !c->dry_run && identity_journals_active()) {
        char base[41], cur[41];
        if (!sp_unity_baseline_read(base)) {
            sp_log(SP_LOG_ERR,
                   "apply: hardware journals exist but the Unity id baseline "
                   "is unreadable - the banned id is unverified; do not launch "
                   "the game");
            ok = 0;
        } else if (!sp_unity_id_compute(cur, NULL, 0, NULL, 0, NULL, 0)) {
            sp_log(SP_LOG_ERR,
                   "apply: cannot read the WMI serials back; the Unity id "
                   "is unverified - do not launch the game");
            ok = 0;
        } else if (!_stricmp(cur, base)) {
            sp_log(SP_LOG_ERR,
                   "apply: Unity deviceUniqueIdentifier is still the "
                   "pre-apply id %s - WMI has not picked up the new "
                   "serials; do not launch the game", base);
            ok = 0;
        }
    }

    /* A vehicle that survived an earlier run keeps the game from starting: an
     * anti-cheat names it ("unload ~XXXXXXXX.sys before launching the game").
     * The loader retires its own vehicle, so a match here is always stale. */
    if (!c->dry_run) {
        char rv[64];
        if (sp_resident_vehicle(rv, sizeof rv))
            sp_log(SP_LOG_WARN,
                   "apply: staged BYOVD vehicle %s is still resident; reboot "
                   "before launching the game", rv);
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
    { VEC_GAMEIDS,  0,           "gameids",       sp_gameids_verify  },
    { VEC_HOSTNAME, JV_HOSTNAME, "hostname",      sp_hostname_verify },
    { VEC_GPT,      JV_GPT,      "gpt",           sp_gpt_verify      },
    { VEC_PNP,      JV_PNP,      "pnp",           sp_pnp_verify      }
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
        if (v->bit == VEC_TRACES || v->bit == VEC_GAMEIDS) {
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

void sp_engine_audit_ids(void) {
    char v[160] = "";
    char host[256] = "";
    DWORD n = sizeof host;

    sp_log(SP_LOG_INFO, "audit: Windows identity");
    if (sp_reg_get_str("SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", v,
                       sizeof v) && v[0])
        sp_log(SP_LOG_INFO, "  MachineGuid  = %s", v);
    v[0] = 0;
    if (sp_reg_get_str("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                       "ProductId", v, sizeof v) && v[0])
        sp_log(SP_LOG_INFO, "  ProductId    = %s", v);
    v[0] = 0;
    if (sp_reg_get_str("SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\"
                       "Hardware Profiles\\0001", "HwProfileGuid", v,
                       sizeof v) && v[0])
        sp_log(SP_LOG_INFO, "  HwProfileGuid= %s", v);
    if (GetComputerNameA(host, &n) && host[0])
        sp_log(SP_LOG_INFO, "  hostname     = %s", host);
    sp_log(SP_LOG_INFO,
           "  journals     = disk=%d firmware=%d biosreg=%d nic=%d gpu=%d "
           "monitor=%d winid=%d volume=%d tpm=%d extra=%d hostname=%d "
           "gpt=%d pnp=%d",
           sp_journal_exists(JV_DISK), sp_journal_exists(JV_SMBIOS),
           sp_journal_exists(JV_BIOSREG), sp_journal_exists(JV_NIC),
           sp_journal_exists(JV_GPU), sp_journal_exists(JV_MONITOR),
           sp_journal_exists(JV_WINID), sp_journal_exists(JV_VOLUME),
           sp_journal_exists(JV_TPM), sp_journal_exists(JV_EXTRA),
           sp_journal_exists(JV_HOSTNAME), sp_journal_exists(JV_GPT),
           sp_journal_exists(JV_PNP));
}

/* Read-only report of the identifiers a driverless build cannot change.  The
 * game's kernel-side reader still sees these, so the operator should know what
 * they are before deciding whether a registry-only spoof is enough.  Gated by
 * the selected vectors so a diagnostic run does not read disabled hardware. */
void sp_engine_residual_report(SP_CTX* c) {
    sp_log(SP_LOG_INFO, "residual: identifiers that remain hardware-derived");
    if (c->vectors & VEC_FIRMWARE) (void)sp_smbios_residual_report();
    if (c->vectors & VEC_DISK)     (void)sp_disk_residual_report();
    if (c->vectors & VEC_GPT)      (void)sp_gpt_residual_report();
    if (c->vectors & VEC_PNP)      (void)sp_pnp_residual_report();
    if (c->vectors & VEC_EXTRA)    (void)sp_cpu_residual_report();
    if (c->vectors & VEC_GPU)      (void)sp_gpu_residual_report();
    sp_log(SP_LOG_INFO, "residual: report complete (read-only)");
}

/* True when the kernel image is loaded and the TPM reply hook is armed.  In
 * that state the live TPM returns the same endorsement key that the cache
 * holds, so a TPM journal is not a mismatch. */
static int kernel_tpm_armed(void) {
    SP_REP rep;
    if (!sp_driver_ready()) return 0;
    memset(&rep, 0, sizeof rep);
    if (!sp_chan_stat(&rep, 2000) || rep.status < 0) return 0;
    return (int)((rep.reserved >> 1) & 1u);
}

/* Read-only report of the mismatch between a rewritten registry view and the
 * raw hardware.  A kernel anti-cheat can cross-check these and treat the
 * difference as tampering (EAC E-0503), so a clean report matters more than a
 * high spoof count. */
int sp_engine_consistency_report(SP_CTX* c) {
    int bad = 0, fw, cpu;
    (void)c;
    sp_log(SP_LOG_INFO, "consistency: registry view vs raw hardware");

    fw = sp_smbios_cache_matches_firmware();
    if (fw == 0) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH mssmbios cache != raw firmware (SMBIOS tamper)");
        ++bad;
    } else if (fw < 0) {
        sp_log(SP_LOG_INFO, "consistency: firmware/cache unreadable (skipped)");
    } else {
        sp_log(SP_LOG_OK, "consistency: SMBIOS cache matches raw firmware");
    }

    cpu = sp_cpu_registry_matches_cpuid();
    if (cpu == 0) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH ProcessorNameString != CPUID brand (CPU tamper)");
        ++bad;
    } else if (cpu < 0) {
        sp_log(SP_LOG_INFO, "consistency: CPUID/registry unreadable (skipped)");
    } else {
        sp_log(SP_LOG_OK, "consistency: CPU name matches CPUID");
    }

    if (sp_disk_pnp_mismatch_report() > 0) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH disk PnP model != IOCTL descriptor (disk tamper)");
        ++bad;
    }
    /* DEVICEMAP\Scsi is a plaintext inquiry mirror outside the PnP cache; the
     * disk vector rewrites it, but a surviving real serial there is exactly
     * the cross-check an anti-cheat runs against the spoofed descriptor. */
    if (sp_disk_devicemap_report() > 0) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH DEVICEMAP inquiry mirror exposes the real "
               "disk (disk tamper)");
        ++bad;
    }
    if (sp_journal_exists(JV_GPU)) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH display name != PCI VendorId/DeviceId (GPU tamper)");
        ++bad;
    }
    if (sp_journal_exists(JV_TPM)) {
        if (!sp_tpm_present()) {
            /* The firmware TPM is off, so there is no live device for the
             * cached values to contradict and nothing for EAC to cross-check.
             * A journal left by an earlier run is stale, not active tampering;
             * counting it would fail every non-elevated preflight on a machine
             * that has no TPM.  The next elevated apply/heal reverts it. */
            sp_log(SP_LOG_INFO,
                   "consistency: TPM absent (disabled in firmware); cached "
                   "values are stale, not a live mismatch");
        } else if (kernel_tpm_armed()) {
            sp_log(SP_LOG_OK,
                   "consistency: TPM cache matches the hooked live TPM");
        } else {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH cached TPM data != live TPM (TPM tamper)");
            ++bad;
        }
    }
    if (sp_biosreg_mismatch_report() > 0) {
        sp_log(SP_LOG_WARN,
               "consistency: MISMATCH HKLM\\HARDWARE\\BIOS != raw firmware (BIOS tamper)");
        ++bad;
    }
    {
        int si = sp_sysinfo_mismatch_report();
        if (si > 0) {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH Control\\SystemInformation != raw firmware "
                   "(BIOS cache tamper)");
            ++bad;
        } else if (si < 0) {
            sp_log(SP_LOG_INFO,
                   "consistency: SystemInformation/firmware unreadable (skipped)");
        }
    }
    {
        int wmi = sp_wmi_identity_mismatch();
        if (wmi > 0) {
            sp_log(SP_LOG_WARN,
                   "consistency: MISMATCH WMI identity != firmware (stale WMI "
                   "provider or surviving original)");
            bad += wmi;
        }
    }

    sp_log(bad ? SP_LOG_WARN : SP_LOG_OK,
           "consistency: %d mismatch(es)%s", bad,
           bad ? " - EAC can see these as tampering"
               : " - registry and hardware agree");
    return bad;
}

/* Read-only gate for the launcher: tells the operator, in one line, whether
 * the machine the game is about to see is fully spoofed. */
int sp_engine_preflight(SP_CTX* c) {
    int bad = 0;
    sp_log(SP_LOG_INFO, "preflight: vectors 0x%04x (%s)", c->vectors,
           c->kernel ? "kernel" : "registry-only");
    {
        /* The exact condition EAC reports at launch: a BYOVD stage is still
         * mapped.  The spoofed values cannot help while this is true. */
        char rv[64];
        if (sp_resident_vehicle(rv, sizeof rv)) {
            sp_log(SP_LOG_ERR,
                   "preflight: BYOVD vehicle %s is still resident - the game "
                   "reports this as \"unload %s before launching the game\"; "
                   "reboot first", rv, rv);
            ++bad;
        }
    }
    {
        /* Our own image is staged from the same %TEMP%\~XXXXXXXX.sys path, so
         * an EAC module scan names it exactly like a vehicle.  Park mode exists
         * to remove it; an image loaded by mistake must not reach launch. */
        char self[64];
        if (sp_resident_self(self, sizeof self) && !c->allow_resident) {
            sp_log(SP_LOG_ERR,
                   "preflight: staged kernel module %s is still mapped - run "
                   "`park` (or %s) before launching the game; "
                   "--allow-resident overrides this for a diagnostic", self,
                   sp_fast_startup()
                       ? "Restart, not Shutdown: Fast Startup keeps the old "
                         "kernel session"
                       : "reboot");
            ++bad;
        }
    }
    {
        /* A loaded Sandboxie/debug/ring0 driver is a separate ban vector from the
         * spoofed ids: EAC scans the module list and names it, and a filter
         * driver such as SbieDrv does not appear in EnumDeviceDrivers.  Report
         * but do not fail: some listed drivers are another anti-cheat, not a
         * cheat, and only the operator can decide whether to stop it. */
        int conflicts = sp_driver_conflict_report();
        if (conflicts)
            sp_log(SP_LOG_WARN,
                   "preflight: %d known-conflict kernel driver(s) are active - "
                   "stop or uninstall them before launching the game",
                   conflicts);
    }
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "preflight: not elevated - registry checks are incomplete");
        ++bad;
    }
    if (c->park) {
        if (sp_driver_ready()) {
            sp_log(SP_LOG_ERR,
                   "preflight: --park requested but the kernel image still "
                   "answers; run `park` before launching the game");
            ++bad;
        } else {
            sp_log(SP_LOG_INFO,
                   "preflight: park mode - no kernel hooks; the cached disk "
                   "descriptor and registry keep the spoofed identity, TPM "
                   "replies are real");
            if (sp_journal_exists(JV_DISK)) {
                int live = sp_disk_park_report();
                if (live) {
                    sp_log(c->kernel ? SP_LOG_ERR : SP_LOG_WARN,
                           "preflight: %d disk descriptor(s) still name the "
                           "original hardware (park patch lost, e.g. after a "
                           "reboot); run apply again", live);
                    if (c->kernel) ++bad;
                }
            }
        }
    } else if (c->kernel) {
        SP_REP rep;
        memset(&rep, 0, sizeof rep);
        if (!sp_driver_ready()) {
            sp_log(SP_LOG_ERR,
                   "preflight: --kernel requested but the channel does not "
                   "answer; load the image with `driver` or apply --kernel");
            ++bad;
        } else if (sp_chan_stat(&rep, 2000) && rep.status >= 0) {
            sp_log(SP_LOG_INFO,
                   "preflight: kernel disk calls=%u queries=%llu patches=%llu "
                   "armed=%u tpm=%u",
                   rep.length, (unsigned long long)rep.physical,
                   (unsigned long long)rep.blocks, rep.reserved & 1u,
                   (rep.reserved >> 1) & 1u);
            if (rep.reserved & 1u)
                sp_log(SP_LOG_OK, "preflight: disk descriptor hook is armed");
            else
                sp_log(SP_LOG_WARN,
                       "preflight: kernel image is loaded but the disk hook is "
                       "not armed (apply --kernel)");
        }
    }
    (void)sp_engine_verify(c);
    bad += c->errors;
    if (identity_journals_active()) {
        char base[41], cur[41];
        if (!sp_unity_baseline_read(base)) {
            sp_log(SP_LOG_ERR,
                   "preflight: hardware journals are active but the Unity id "
                   "baseline is missing - cannot prove the banned id changed");
            ++bad;
        } else if (!sp_unity_id_compute(cur, NULL, 0, NULL, 0, NULL, 0)) {
            sp_log(SP_LOG_ERR,
                   "preflight: cannot read Win32 serials through WMI - the "
                   "hardware identity is unverified");
            ++bad;
        } else if (!_stricmp(cur, base)) {
            sp_log(SP_LOG_ERR,
                   "preflight: Unity deviceUniqueIdentifier is still the "
                   "pre-apply id %s - the banned hardware id is live; run "
                   "`apply` with firmware/winid or reboot to recycle WMI",
                   base);
            ++bad;
        } else {
            sp_log(SP_LOG_OK,
                   "preflight: Unity deviceUniqueIdentifier differs from the "
                   "pre-apply id");
        }
    }
    sp_engine_residual_report(c);
    {
        int mismatch = sp_engine_consistency_report(c);
        if (mismatch) {
            if (c->park) {
                /* Park mode is an explicit trade: the module is gone, so the
                 * disk descriptor and TPM cannot be rewritten live.  The
                 * registry and the on-disk serial still carry the fake id. */
                sp_log(SP_LOG_WARN,
                       "preflight: %d registry/hardware mismatch(es) remain - "
                       "park mode cannot rewrite live disk/TPM replies; EAC may "
                       "read them as tampering", mismatch);
            } else {
                sp_log(SP_LOG_ERR,
                       "preflight: %d registry/hardware mismatch(es) - EAC reads "
                       "these as tampering; run `heal` before launching",
                       mismatch);
                bad += mismatch;
            }
        }
    }
    if (bad) {
        sp_log(SP_LOG_ERR, "preflight: NOT READY (%d problem(s)) - do not launch the game", bad);
        return 0;
    }
    sp_log(SP_LOG_OK,
           "preflight: READY - every selected vector matches its journal%s",
           c->park ? " (parked; live disk/TPM replies are real)" : "");
    return 1;
}

/* Full cleanup for a contaminated machine.
 *
 * Phase 1 reverts the journals of the vectors that cannot be derived from the
 * hardware (NIC, monitor, MachineGuid, volume serial, hostname, TPM, GPU), so
 * the real values come back.  Phase 2 rebuilds the vectors that *can* be
 * derived (SMBIOS cache, BIOS mirror, SystemInformation, CPU name, disk PnP)
 * from the raw firmware table, CPUID and the storage descriptor - no journal
 * and no backup needed.  Rebuilt journals are then dropped because their
 * "originals" are suspect. */
int sp_engine_heal(SP_CTX* c) {
    int ok = 1, before, after, saved_force;
    c->errors = 0;
    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "heal: run this from an elevated prompt");
        return 0;
    }
    sp_log(SP_LOG_INFO,
           "heal: revert non-derivable vectors, then rebuild the rest from hardware");
    before = sp_engine_consistency_report(c);

    if (c->dry_run) {
        static const struct { unsigned jv; const char* name; } rows[] = {
            { JV_TPM, "tpm" }, { JV_VOLUME, "volume" }, { JV_WINID, "winid" },
            { JV_MONITOR, "monitor" }, { JV_NIC, "nic" },
            { JV_HOSTNAME, "hostname" }, { JV_EXTRA, "extra" },
            { JV_GPU, "gpu" }, { JV_GPT, "gpt" }, { JV_PNP, "pnp" },
            { JV_SMBIOS, "firmware" }, { JV_BIOSREG, "bios-registry" },
            { JV_DISK, "disk" }
        };
        unsigned i;
        for (i = 0; i < sizeof rows / sizeof rows[0]; ++i)
            if (sp_journal_exists(rows[i].jv))
                sp_log(SP_LOG_INFO, "heal: %s journal would be reverted", rows[i].name);
    } else {
        int bad = 0;
        saved_force = c->force;
        c->force = 1;              /* force: heal must not stop on drift */
        if (sp_journal_exists(JV_TPM) && !sp_tpm_apply(c, 1)) {
            sp_log(SP_LOG_WARN,
                   "heal: TPM cache could not be restored (journal kept); clear "
                   "the TPM in firmware setup if the game still objects");
            bad = 1;
        }
        if (sp_journal_exists(JV_VOLUME) && !sp_volume_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_WINID) && !sp_winid_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_MONITOR) && !sp_monitor_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_NIC) && !sp_nic_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_HOSTNAME) && !sp_hostname_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_EXTRA) && !sp_extra_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_GPU) && !sp_gpu_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_GPT) && !sp_gpt_apply(c, 1)) bad = 1;
        if (sp_journal_exists(JV_PNP) && !sp_pnp_apply(c, 1)) bad = 1;
        c->force = saved_force;
        if (bad)
            sp_log(SP_LOG_WARN,
                   "heal: at least one non-derivable vector could not be fully "
                   "restored; hardware rebuild continues");
    }

    if (!sp_smbios_heal(c)) ok = 0;
    if (!sp_biosreg_heal(c)) ok = 0;
    if (!sp_extra_heal(c)) ok = 0;
    if (!sp_disk_heal(c)) ok = 0;

    if (!c->dry_run && ok) {
        sp_journal_remove(JV_SMBIOS);
        sp_journal_remove(JV_BIOSREG);
        sp_journal_remove(JV_DISK);
        sp_journal_remove(JV_EXTRA);
        sp_log(SP_LOG_INFO,
               "heal: rebuilt smbios/biosreg/disk/extra journals dropped (hardware "
               "is now authoritative)");
    }

    after = sp_engine_consistency_report(c);
    sp_log(after ? SP_LOG_WARN : SP_LOG_OK,
           "heal: %d -> %d mismatch(es)%s", before, after,
           after ? " - re-run elevated and reboot before launching the game"
                 : " - machine is consistent; reboot before launching the game");
    if (after) ok = 0;
    return ok;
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
           "repair: the mssmbios cache and the BIOS mirror are rebuilt by the "
           "next apply; MachineGuid, ProductId, InstallDate and the volume "
           "serial cannot be derived from hardware, so restore them from a "
           "backup");
    return ok;
}

int sp_engine_restore(SP_CTX* c) {
    static const struct { unsigned jv; const char* name; } rows[] = {
        { JV_DISK, "disk" }, { JV_SMBIOS, "firmware" },
        { JV_BIOSREG, "bios-registry" }, { JV_NIC, "nic" },
        { JV_GPU, "gpu" }, { JV_MONITOR, "monitor" },
        { JV_WINID, "winid" }, { JV_VOLUME, "volume" },
        { JV_TPM, "tpm" }, { JV_EXTRA, "extra" },
        { JV_HOSTNAME, "hostname" }, { JV_GPT, "gpt" },
        { JV_PNP, "pnp" }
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
        if (c->vectors & VEC_GAMEIDS)
            sp_log(SP_LOG_INFO,
                   "restore: gameid caches regenerate on the next launch and "
                   "cannot be restored");
        sp_log(SP_LOG_OK, "restore: dry run - %u journal(s) left untouched", pending);
        return 1;
    }
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "restore: run this from an elevated prompt");
        return 0;
    }
    /* Disarm the live hooks first, even when the matching journal is gone, so
     * the hardware descriptors stop being rewritten.  The SMBIOS physical
     * revert needs the patch list and runs inside sp_smbios_apply below. */
    if (sp_driver_ready()) {
        SP_DISK_HDR dh;
        SP_TPM_HDR th;
        SP_REP rep;
        memset(&dh, 0, sizeof dh);
        memset(&th, 0, sizeof th);
        memset(&rep, 0, sizeof rep);
        if (sp_chan_disk(&dh, NULL, 0, 0, &rep, 3000) && rep.status >= 0)
            sp_log(SP_LOG_INFO, "restore: disk kernel hook disarmed");
        memset(&rep, 0, sizeof rep);
        if (sp_chan_tpm(&th, &rep, 3000) && rep.status >= 0)
            sp_log(SP_LOG_INFO, "restore: tpm kernel hook disarmed");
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
        if (sp_journal_exists(JV_PNP) && !sp_pnp_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_GPT) && !sp_gpt_apply(c, 1)) ++bad;
        if (sp_journal_exists(JV_DISK) && !sp_disk_apply(c, 1)) ++bad;
        if (bad) {
            sp_log(SP_LOG_ERR, "restore: %d vector(s) failed; journal(s) kept", bad);
            return 0;
        }
    }
    sp_log(SP_LOG_OK, "restore: done");
    return 1;
}

/* Drop the persistent fake-identity seed and the files that record the id it
 * produced.  This is the one-way half of a fresh start: journals hold the real
 * originals, so they must all be settled first, otherwise a later restore would
 * bring back the burned identity's hardware values. */
int sp_engine_rotate(SP_CTX* c) {
    static const struct { unsigned jv; const char* name; } rows[] = {
        { JV_DISK, "disk" }, { JV_SMBIOS, "firmware" },
        { JV_BIOSREG, "bios-registry" }, { JV_NIC, "nic" },
        { JV_GPU, "gpu" }, { JV_MONITOR, "monitor" },
        { JV_WINID, "winid" }, { JV_VOLUME, "volume" },
        { JV_TPM, "tpm" }, { JV_EXTRA, "extra" },
        { JV_HOSTNAME, "hostname" }, { JV_GPT, "gpt" },
        { JV_PNP, "pnp" }
    };
    unsigned i;
    int active = 0;

    c->errors = 0;
    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "rotate: run this from an elevated prompt");
        return 0;
    }
    for (i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
        if (!sp_journal_exists(rows[i].jv)) continue;
        sp_log(SP_LOG_ERR,
               "rotate: the %s journal is active; run `restore` first so the "
               "real originals are back before the seed changes", rows[i].name);
        active = 1;
    }
    if (active) return 0;
    if (c->dry_run) {
        sp_log(SP_LOG_INFO,
               "rotate: would delete id.dat, the Unity baseline and the gameids "
               "marker (dry run)");
        return 1;
    }
    if (!sp_id_rotate()) {
        sp_log(SP_LOG_ERR, "rotate: cannot delete id.dat");
        return 0;
    }
    if (!sp_unity_baseline_clear()) {
        sp_log(SP_LOG_ERR, "rotate: cannot delete the Unity id baseline");
        return 0;
    }
    if (!sp_gameids_marker_clear()) {
        sp_log(SP_LOG_ERR, "rotate: cannot delete the gameids marker");
        return 0;
    }
    /* The channel name is only live while an image is mapped.  With no image,
     * drop it so the next load starts from a clean negotiated suffix. */
    {
        char self[64];
        if (!sp_driver_ready() && !sp_resident_self(self, sizeof self))
            sp_chan_clear();
    }
    sp_log(SP_LOG_OK,
           "rotate: seed and prior-id files removed; the next apply generates a "
           "new machine-wide identity");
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
    {
        /* The identity stream must be stable for one key and differ across
         * keys; otherwise apply -> restore -> apply would hand the server a
         * different HWID every session. */
        unsigned x1, x2, y;
        sp_id_reset("selftest-a"); x1 = sp_id32();
        sp_id_reset("selftest-a"); x2 = sp_id32();
        sp_id_reset("selftest-b"); y = sp_id32();
        if (x1 != x2 || x1 == y) {
            sp_log(SP_LOG_ERR, "id stream: FAIL");
            ok = 0;
        } else {
            sp_log(SP_LOG_OK, "id stream: deterministic");
        }
    }
    if (!sp_smbios_selftest()) ok = 0;
    if (!sp_gameids_selftest()) {
        sp_log(SP_LOG_ERR, "gameids marker: FAIL");
        ok = 0;
    } else {
        sp_log(SP_LOG_OK, "gameids marker: obfuscated roundtrip ok");
    }
    if (!sp_unity_selftest()) {
        sp_log(SP_LOG_ERR, "unity baseline: FAIL");
        ok = 0;
    } else {
        sp_log(SP_LOG_OK, "unity baseline: obfuscated roundtrip ok");
    }
    if (!sp_gpt_selftest()) ok = 0;
    if (!sp_pnp_selftest()) ok = 0;
    if (!sp_disk_selftest()) ok = 0;
    if (!sp_reg_selftest()) {
        sp_log(SP_LOG_ERR, "reg selftest: REG_SZ is not UTF-16LE");
        ok = 0;
    } else {
        sp_log(SP_LOG_OK, "reg selftest: REG_SZ is UTF-16LE");
    }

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
    sp_progdata_cleanup_empty();
    sp_log(ok ? SP_LOG_OK : SP_LOG_ERR, "selftest: %s", ok ? "PASS" : "FAIL");
    return ok;
}
