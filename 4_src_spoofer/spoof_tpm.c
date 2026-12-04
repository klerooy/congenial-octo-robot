/* spoof_tpm.c - TPM identity vector, registry-only.
 *
 * Driverless build: this rewrites the registry mirror Windows keeps for the
 * TPM service - the firmware version strings and the cached endorsement
 * public key (a CNG BCRYPT_RSAKEY_BLOB named "RSA1"), plus, optionally, the
 * EAC platform quote key so the anti-cheat re-provisions its own TPM
 * identity.  A live TPM2_GetCapability/ReadPublic query still sees the real
 * device; there is no kernel hook.  A machine whose firmware exposes no TPM
 * is skipped instead of failing the vector.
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
    sp_random(m, 256);
    m[0] |= 0x80;      /* exactly 2048 bits */
    m[255] |= 1;       /* RSA moduli are odd */
}

/* Build a fresh BCRYPT_RSAKEY_BLOB.  The header and public exponent of the
 * live key are kept; only the modulus changes, which is the part the TPM (and
 * every consumer of the cache) treats as the endorsement identity. */
static void build_ekpub(const unsigned char* old, DWORD oldlen,
                        unsigned char out[EK_BLOB_LEN]) {
    DWORD explen = 3;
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

/* A firmware TPM that is disabled in BIOS leaves no WMI manufacturer value and
 * no cached endorsement key.  There is nothing to spoof in that state, and
 * failing the vector would make preflight fail for a machine that simply has no
 * TPM. */
int sp_tpm_present(void) {
    DWORD man = 0;
    unsigned char* ek = NULL;
    DWORD ekl = 0, ekt = 0;
    int has_tpm = sp_reg_get_dword(TPM_WMI, "TaskManufacturerId", &man);
    int has_ek = sp_reg_get(TPM_ENDOR, "EkPub", &ekt, &ek, &ekl);
    free(ek);
    return has_tpm || has_ek;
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

int sp_tpm_apply(SP_CTX* c, int restore) {
    if (!restore && !sp_tpm_present()) {
        sp_log(SP_LOG_INFO, "tpm: device absent (disabled in firmware) - skipping");
        return 1;               /* success: nothing to spoof */
    }

    if (restore) {
        unsigned drift = 0;
        int n;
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
        /* AMD fTPM builds read 3.9x.y.z.  Keep a plausible major and move the
         * minor, build and revision so the cached WMI strings look like a
         * normal firmware update. */
        {
            int old1 = v[1], pick, k;
            if (v[0] != 3 || old1 < 90 || old1 > 99) { v[0] = 3; old1 = 95; }
            v[1] = old1;
            for (k = 0; k < 8; ++k) {
                pick = 90 + (int)(sp_rand32() % 10);
                if (pick != old1) { v[1] = pick; break; }
            }
            if (v[1] == old1) v[1] = (old1 == 99) ? 98 : old1 + 1;
            v[2] = (int)(sp_rand32() % 10);
            v[3] = (int)(sp_rand32() % 10);
        }
        ver_format(v, newfw, sizeof newfw);

        sp_reg_get(TPM_ENDOR, "EkPub", &ekt, &ek, &ekl);
        build_ekpub(ek, ekl, newpub);

        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "tpm: firmware %s -> %s", fw, newfw);
            sp_log(SP_LOG_INFO, "tpm: EK cache %s, rotate public modulus",
                   (ek && ekl) ? "present" : "absent");
            sp_log(SP_LOG_INFO, "tpm: live queries stay real; quote key %s",
                   c->tpm_quote_key ? "rotation requested" : "kept");
            free(ek);
            return 1;
        }

        j = sp_journal_begin(JV_TPM);
        if (!j) return 0;

        if (jset(j, TPM_WMI, "TaskFirmwareVersion", REG_SZ,
                 newfw, (DWORD)strlen(newfw) + 1)) ++wrote;
        else sp_log(SP_LOG_WARN, "tpm: TaskFirmwareVersion write failed (%lu)",
                    GetLastError());

        if (jset(j, TPM_WMI, "FirmwareVersionAtLastProvision", REG_SZ,
                 newfw, (DWORD)strlen(newfw) + 1)) ++wrote;
        else sp_log(SP_LOG_WARN, "tpm: FirmwareVersionAtLastProvision write failed (%lu)",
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
                    sp_random(nq, ql);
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
            sp_log(SP_LOG_ERR, "tpm: nothing applied");
            free(ek);
            return 0;
        }
        if (!sp_journal_commit(j)) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "tpm: journal write failed");
            free(ek);
            return 0;
        }
        sp_log(SP_LOG_OK, "tpm: firmware %s -> %s", fw, newfw);

        free(ek);
        sp_log(SP_LOG_INFO,
               "tpm: registry-only (driverless) - cached firmware and EK "
               "changed; live TPM queries still see the real device");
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
