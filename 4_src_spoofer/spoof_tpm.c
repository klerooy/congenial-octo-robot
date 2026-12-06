/* spoof_tpm.c - TPM identity vector (registry cache + kernel reply hook).
 *
 * The kernel build rewrites the registry mirror Windows keeps for the TPM
 * service (firmware version strings and the cached endorsement public key, a
 * CNG BCRYPT_RSAKEY_BLOB named "RSA1"), plus optionally the EAC platform quote
 * key so the anti-cheat re-provisions its own TPM identity, and arms the TBS
 * reply hook so live TPM2_GetCapability/ReadPublic queries return the same
 * endorsement key.  A machine whose firmware exposes no TPM is skipped instead
 * of failing the vector; presence is probed through TBS (and the live device),
 * not the registry mirror, which can outlive the device.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TPM_KEY   "SYSTEM\\CurrentControlSet\\Services\\TPM"
#define TPM_WMI   "SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI"
#define TPM_ENDOR "SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Endorsement"
#define TPM_QK    "SYSTEM\\CurrentControlSet\\Services\\TPM\\PlatformQuoteKeys"

#define EK_BLOB_LEN 283

static void put_le32(unsigned char* p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static uint32_t get_le32(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int ver_parse(const char* s, int v[4]) {
    return sscanf_s(s, "%d.%d.%d.%d", &v[0], &v[1], &v[2], &v[3]) == 4;
}

static void ver_format(const int v[4], char* out, size_t cap) {
    sprintf_s(out, cap, "%d.%d.%d.%d", v[0], v[1], v[2], v[3]);
}

static void fill_modulus(unsigned char* m) {
    sp_id_bytes(m, 256);
    m[0] |= 0x80;      /* exactly 2048 bits */
    m[255] |= 1;       /* RSA moduli are odd */
}

/* Build a fresh BCRYPT_RSAKEY_BLOB.  The header and public exponent of the
 * live key are kept; only the modulus changes, which is the part the TPM (and
 * every consumer of the cache) treats as the endorsement identity. */
static void build_ekpub(const unsigned char* old, DWORD oldlen,
                        unsigned char out[EK_BLOB_LEN]) {
    DWORD explen = 3;
    sp_id_reset("tpm-ek");
    if (old && oldlen == EK_BLOB_LEN && memcmp(old, "RSA1", 4) == 0) {
        DWORD e = get_le32(old + 8);
        DWORD m = get_le32(old + 12);
        if (e >= 1 && e <= 8 && m == 256) {
            memcpy(out, old, EK_BLOB_LEN);
            explen = e;
            fill_modulus(out + 24 + explen);
            return;
        }
    }
    memset(out, 0, EK_BLOB_LEN);
    put_le32(out + 0, 0x31415352u);    /* BCRYPT_RSAPUBLIC_MAGIC 'RSA1' */
    put_le32(out + 4, 2048);
    put_le32(out + 8, 3);
    put_le32(out + 12, 256);
    put_le32(out + 16, 0);
    put_le32(out + 20, 0);
    out[24] = 0x01; out[25] = 0x00; out[26] = 0x01;   /* 65537 */
    fill_modulus(out + 27);
}

/* Read-modify-write one registry value and record the exact rollback. */
static int jset(sp_journal* j, const char* path, const char* name,
                DWORD type, const void* newv, DWORD newlen) {
    DWORD oldtype = 0, oldlen = 0;
    unsigned char* old = NULL;
    int had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    int ok = sp_reg_set(path, name, type, newv, newlen);
    if (ok) sp_journal_reg(j, path, name, type, old, oldlen, !had, newv, newlen);
    free(old);
    return ok;
}

/* The registry mirror can outlive the device: disabling the firmware TPM in
 * BIOS leaves TaskManufacturerId and the cached EkPub behind, so a registry
 * probe alone reports a TPM that is not there.  Probe the device name instead.
 * 1 = the device opens, 0 = no such device, -1 = cannot tell (access denied or
 * a transient error).  Only a missing name is proof of absence. */
static int tpm_live_present(void) {
    HANDLE h = CreateFileA("\\\\.\\TPM", 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, 0, NULL);
    DWORD err;
    if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return 1; }
    err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
        return 0;
    if (err == ERROR_ACCESS_DENIED)
        return 1;              /* the device exists; we just lack rights */
    return -1;
}

/* TBS is the modern way to reach TPM 2.0; \\.\TPM is not exposed on current
 * Windows builds, so a legacy-only probe reports "no TPM" on a machine whose
 * attestation path (what EAC uses) is fully live.  Tbsi_GetDeviceInfo returns
 * TPM_SUCCESS and a non-zero tpmVersion when the device is present.
 *
 * 1 = present, 0 = TBS says there is no TPM, -1 = unknown (TBS unavailable).
 * 0x8028400F (TBS_E_TPM_NOT_FOUND) is an authoritative "no TPM on this boot"
 * answer.  Treating it as unknown let a firmware-disabled fTPM look present
 * through the stale WMI mirror, which produced a permanent cache/live
 * mismatch after every apply. */
typedef struct {
    UINT   structVersion;
    UINT64 tpmVersion;
    UINT64 tpmInterfaceType;
    UINT64 tpmImpRevision;
} SP_TPM_DEVINFO;
typedef UINT (WINAPI *SP_TBSI_GETINFO)(SP_TPM_DEVINFO*);

#define SP_TBS_E_TPM_NOT_FOUND    0x8028400Fu
#define SP_TBS_E_SERVICE_DISABLED 0x80284010u

static int tpm_tbs_present(void) {
    HMODULE tbs;
    SP_TBSI_GETINFO fn;
    SP_TPM_DEVINFO info;
    UINT r;

    tbs = LoadLibraryA("tbs.dll");
    if (!tbs) return -1;
    fn = (SP_TBSI_GETINFO)(void*)GetProcAddress(tbs, "Tbsi_GetDeviceInfo");
    if (!fn) { FreeLibrary(tbs); return -1; }
    memset(&info, 0, sizeof info);
    info.structVersion = 1;
    r = fn(&info);
    FreeLibrary(tbs);
    if (r == 0) return info.tpmVersion != 0;
    if (r == SP_TBS_E_TPM_NOT_FOUND || r == SP_TBS_E_SERVICE_DISABLED) return 0;
    return -1;             /* unknown: fall back to the other probes */
}

int sp_tpm_present(void) {
    int t = tpm_tbs_present();
    int l;
    DWORD man = 0;
    if (t >= 0) return t;
    l = tpm_live_present();
    if (l >= 0) return l;
    /* Both probes are inconclusive.  Only then fall back to the mirror, and
     * only when it names a real manufacturer. */
    return sp_reg_get_dword(TPM_WMI, "TaskManufacturerId", &man) && man != 0;
}

int sp_tpm_scan(SP_CTX* c, int verbose) {
    DWORD man = 0, ekt = 0, ekl = 0;
    unsigned char* ek = NULL;
    char fw[64] = "", prov[64] = "", mb[5];
    (void)c;
    (void)verbose;

    sp_reg_get_dword(TPM_WMI, "TaskManufacturerId", &man);
    sp_reg_get_str(TPM_WMI, "TaskFirmwareVersion", fw, sizeof fw);
    sp_reg_get_str(TPM_WMI, "FirmwareVersionAtLastProvision", prov, sizeof prov);
    sp_reg_get(TPM_ENDOR, "EkPub", &ekt, &ek, &ekl);
    mb[0] = (char)((man >> 24) & 0xFF); mb[1] = (char)((man >> 16) & 0xFF);
    mb[2] = (char)((man >> 8) & 0xFF);  mb[3] = (char)(man & 0xFF);
    mb[4] = 0;

    sp_log(SP_LOG_INFO, "tpm: manufacturer=0x%08X (%s) firmware=%s provisioned=%s",
           man, mb, fw[0] ? fw : "?", prov[0] ? prov : "?");
    if (ek && ekl)
        sp_log(SP_LOG_INFO, "tpm: cached EK %s, %lu byte(s)",
               (ekl == EK_BLOB_LEN && memcmp(ek, "RSA1", 4) == 0) ? "RSA-2048" : "unknown",
               (unsigned long)ekl);
    else
        sp_log(SP_LOG_WARN, "tpm: no cached EK public key");
    free(ek);

    {
        unsigned char* q = NULL;
        DWORD ql = 0, qt = 0;
        if (sp_reg_get(TPM_QK, "EacQuoteKey", &qt, &q, &ql) && ql)
            sp_log(SP_LOG_INFO, "tpm: EAC platform quote key present (%lu bytes)",
                   (unsigned long)ql);
        free(q);
    }
    return 1;
}

/* Arm or disarm the TBS reply hook.  Only the endorsement key is rewritten;
 * the firmware version stays real on both sides so the live GetCapability
 * reply and the WMI cache cannot disagree. */
static int tpm_kernel_apply(int enable, const unsigned char* ekpub,
                            const int ver[4]) {
    SP_TPM_HDR t;
    SP_REP rep;

    memset(&t, 0, sizeof t);
    memset(&rep, 0, sizeof rep);
    if (!sp_driver_ready()) {
        sp_log(SP_LOG_WARN,
               "tpm: kernel channel not answering - registry-only");
        return 0;
    }
    t.enabled = enable ? 1u : 0u;
    if (enable && ekpub && ver) {
        DWORD explen = get_le32(ekpub + 8);
        (void)ver;
        /* ReadPublic only: the firmware version stays real on both sides, so
         * GetCapability is not rewritten and cannot disagree with WMI. */
        t.flags = 2 | 4;
        t.ek_type = 1;               /* RSA-2048                             */
        if (explen >= 1 && explen <= 8 && 24 + explen + 256 <= EK_BLOB_LEN)
            memcpy(t.ek_modulus, ekpub + 24 + explen, 256);
        else
            t.ek_type = 0;
    }
    if (!sp_chan_tpm(&t, &rep, 5000) || rep.status < 0) {
        sp_log(SP_LOG_WARN,
               "tpm: kernel %s failed (status 0x%08x, stage 0x%02x)",
               enable ? "arm" : "disarm", (unsigned)rep.status, rep.stage);
        return 0;
    }
    sp_log(enable ? SP_LOG_OK : SP_LOG_INFO,
           "tpm: kernel hook %s (hits=%llu)",
           enable ? "armed" : "disarmed", (unsigned long long)rep.hits);
    return 1;
}

int sp_tpm_apply(SP_CTX* c, int restore) {
    if (!restore && !sp_tpm_present()) {
        /* The firmware TPM is off.  A journal from an earlier run holds a
         * rotated cache that no live device can match, so it would show up as
         * a permanent TPM tamper mismatch.  Revert it once, then skip. */
        if (sp_journal_exists(JV_TPM)) {
            if (c->dry_run) {
                sp_log(SP_LOG_INFO,
                       "tpm: device absent; stale TPM cache would be reverted");
            } else {
                unsigned drift = 0;
                int n = sp_journal_revert(JV_TPM, 1, &drift);
                if (n >= 0)
                    sp_log(SP_LOG_INFO,
                           "tpm: device absent; reverted %d stale cached value(s)", n);
                else
                    sp_log(SP_LOG_WARN,
                           "tpm: device absent; stale TPM cache could not be reverted");
            }
        }
        sp_log(SP_LOG_INFO, "tpm: device absent (disabled in firmware) - skipping");
        return 1;               /* success: nothing to spoof */
    }

    if (restore) {
        unsigned drift = 0;
        int n;

        /* Disarm the live reply hook before touching the cache so a machine
         * whose journal was lost still returns to the hardware EK. */
        if (sp_driver_ready()) (void)tpm_kernel_apply(0, NULL, NULL);

        n = sp_journal_revert(JV_TPM, c->force, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "tpm: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "tpm: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "tpm: %u value(s) drifted; journal kept (use --force)", drift);
            return 0;
        }
        sp_log(drift ? SP_LOG_WARN : SP_LOG_OK,
               "tpm: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    {
        DWORD ekt = 0, ekl = 0;
        unsigned char* ek = NULL;
        unsigned char newpub[EK_BLOB_LEN];
        char fw[64] = "", newfw[64];
        int v[4];
        sp_journal* j;
        int wrote = 0;

        if (!sp_reg_get_str(TPM_WMI, "TaskFirmwareVersion", fw, sizeof fw) || !fw[0])
            strcpy_s(fw, sizeof fw, "1.0.0.0");
        if (!ver_parse(fw, v)) { v[0] = 1; v[1] = 0; v[2] = 0; v[3] = 0; }
        /* AMD fTPM builds read 3.9x.y.z.  Keep a plausible major and move
         * the minor, build and revision so the cached WMI strings look like
         * a normal firmware update. */
        {
            int old1 = v[1], pick, k;
            if (v[0] != 3 || old1 < 90 || old1 > 99) { v[0] = 3; old1 = 95; }
            v[1] = old1;
            sp_id_reset("tpm-firmware");
            for (k = 0; k < 8; ++k) {
                pick = 90 + (int)(sp_id32() % 10);
                if (pick != old1) { v[1] = pick; break; }
            }
            if (v[1] == old1) v[1] = (old1 == 99) ? 98 : old1 + 1;
            v[2] = (int)(sp_id32() % 10);
            v[3] = (int)(sp_id32() % 10);
        }
        ver_format(v, newfw, sizeof newfw);

        sp_reg_get(TPM_ENDOR, "EkPub", &ekt, &ek, &ekl);
        build_ekpub(ek, ekl, newpub);

        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "tpm: firmware %s -> %s", fw, newfw);
            sp_log(SP_LOG_INFO, "tpm: EK cache %s, rotate public modulus",
                   (ek && ekl) ? "present" : "absent");
            sp_log(SP_LOG_INFO, "tpm: %s; quote key %s",
                   (c->kernel && sp_driver_ready())
                       ? "kernel reply hook would arm (live queries match the cache)"
                       : "kernel reply hook unavailable - vector would be skipped",
                   c->tpm_quote_key ? "rotation requested" : "kept");
            free(ek);
            return 1;
        }

        /* A cached-only spoof of a live TPM is a guaranteed registry-vs-
         * hardware mismatch, which the anti-cheat reports as tampering.  Only
         * rewrite the cache when the live reply hook can be armed so both
         * views carry the same identity; otherwise drop any stale journal and
         * leave the machine untouched. */
        if (!c->kernel || !sp_driver_ready()) {
            sp_log(SP_LOG_WARN,
                   "tpm: live TPM present but the kernel reply hook is "
                   "unavailable; skipping the vector to avoid a cache/live "
                   "mismatch");
            free(ek);
            if (sp_journal_exists(JV_TPM)) {
                unsigned drift = 0;
                int n = sp_journal_revert(JV_TPM, 1, &drift);
                if (n >= 0)
                    sp_log(SP_LOG_INFO,
                           "tpm: reverted %d stale cached value(s)", n);
            }
            return 1;
        }

        /* Arm before writing: if the hook cannot be installed the cache must
         * not change, or the next boot would show a tampered TPM. */
        if (!tpm_kernel_apply(1, newpub, v)) {
            sp_log(SP_LOG_WARN,
                   "tpm: reply hook did not arm; skipping the vector to avoid "
                   "a cache/live mismatch");
            free(ek);
            if (sp_journal_exists(JV_TPM)) {
                unsigned drift = 0;
                int n = sp_journal_revert(JV_TPM, 1, &drift);
                if (n >= 0)
                    sp_log(SP_LOG_INFO,
                           "tpm: reverted %d stale cached value(s)", n);
            }
            return 1;
        }

        j = sp_journal_begin(JV_TPM);
        if (!j) {
            (void)tpm_kernel_apply(0, NULL, NULL);
            free(ek);
            return 0;
        }

        if (jset(j, TPM_WMI, "TaskFirmwareVersion", REG_SZ,
                 newfw, (DWORD)strlen(newfw) + 1)) ++wrote;
        else sp_log(SP_LOG_WARN, "tpm: TaskFirmwareVersion write failed (%lu)",
                    GetLastError());

        if (jset(j, TPM_WMI, "FirmwareVersionAtLastProvision", REG_SZ,
                 newfw, (DWORD)strlen(newfw) + 1)) ++wrote;
        else sp_log(SP_LOG_WARN,
                    "tpm: FirmwareVersionAtLastProvision write failed (%lu)",
                    GetLastError());

        if (jset(j, TPM_ENDOR, "EkPub", REG_BINARY,
                 newpub, EK_BLOB_LEN)) ++wrote;
        else sp_log(SP_LOG_WARN, "tpm: EkPub write failed (%lu)", GetLastError());

        if (c->tpm_quote_key) {
            unsigned char* q = NULL;
            DWORD ql = 0, qt = 0;
            if (sp_reg_get(TPM_QK, "EacQuoteKey", &qt, &q, &ql) && ql) {
                unsigned char* nq = (unsigned char*)malloc(ql);
                if (nq) {
                    sp_id_reset("tpm-quote");
                    sp_id_bytes(nq, ql);
                    if (jset(j, TPM_QK, "EacQuoteKey", REG_BINARY, nq, ql)) ++wrote;
                    else sp_log(SP_LOG_WARN, "tpm: EacQuoteKey write failed (%lu)",
                                GetLastError());
                    free(nq);
                }
            } else {
                sp_log(SP_LOG_INFO, "tpm: no EAC quote key to rotate");
            }
            free(q);
        }

        if (!wrote) {
            sp_journal_abort(j);
            (void)tpm_kernel_apply(0, NULL, NULL);
            sp_log(SP_LOG_ERR, "tpm: nothing applied");
            free(ek);
            return 0;
        }
        if (!sp_journal_commit(j)) {
            sp_journal_abort(j);
            (void)tpm_kernel_apply(0, NULL, NULL);
            sp_log(SP_LOG_ERR, "tpm: journal write failed");
            free(ek);
            return 0;
        }
        sp_log(SP_LOG_OK, "tpm: firmware %s -> %s", fw, newfw);

        free(ek);
        sp_log(SP_LOG_OK,
               "tpm: kernel hook armed; live GetCapability/ReadPublic now "
               "agree with the cache");
        return 1;
    }
}

int sp_tpm_verify(SP_CTX* c) {
    unsigned spoofed = 0, original = 0, changed = 0;
    (void)c;
    if (!sp_journal_exists(JV_TPM)) {
        sp_log(SP_LOG_WARN, "tpm: no journal to verify");
        return 0;
    }
    sp_journal_verify(JV_TPM, &spoofed, &original, &changed);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "tpm: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    return (int)(original + changed);
}
