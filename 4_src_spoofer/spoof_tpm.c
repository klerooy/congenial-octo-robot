/* spoof_tpm.c - TPM identity vector.
 *
 * Two halves that must agree:
 *
 *   - the registry mirror Windows keeps for the TPM service: the firmware
 *     version strings and the cached endorsement public key (a CNG
 *     BCRYPT_RSAKEY_BLOB named "RSA1"), plus, optionally, the EAC platform
 *     quote key so the anti-cheat re-provisions its own TPM identity;
 *
 *   - the live TPM path.  The kernel driver hooks the TPM function driver's
 *     IRP_MJ_DEVICE_CONTROL and rewrites TPM2_GetCapability property values
 *     (manufacturer, vendor strings, firmware versions) and the endorsement
 *     key returned by TPM2_ReadPublic, recomputing the object Name so the
 *     reply stays self-consistent.
 *
 * The EK public key is generated once here and used for both halves, so a
 * reader that consults the registry and one that talks to the TPM see the
 * same key.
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
#define DEFAULT_MANUFACTURER 0x414D4400u   /* 'AMD\0' */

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
    SP_REP rep;

    if (restore) {
        SP_TPM_HDR z;
        unsigned drift = 0;
        int n;
        memset(&z, 0, sizeof z);
        z.enabled = 0;
        if (sp_driver_ready()) sp_chan_tpm(&z, &rep, 3000);
        n = sp_journal_revert(JV_TPM, c->force, &drift);
        if (n < 0) {
            sp_log(SP_LOG_WARN, "tpm: no journal to restore");
            return 0;
        }
        sp_log(drift ? SP_LOG_WARN : SP_LOG_OK,
               "tpm: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    {
        DWORD man = 0, ekt = 0, ekl = 0;
        unsigned char* ek = NULL;
        unsigned char newpub[EK_BLOB_LEN];
        char fw[64] = "", newfw[64];
        int v[4];
        SP_TPM_HDR h;
        sp_journal* j;
        int wrote = 0;
        DWORD explen;

        sp_reg_get_dword(TPM_WMI, "TaskManufacturerId", &man);
        if (!man) man = DEFAULT_MANUFACTURER;
        if (!sp_reg_get_str(TPM_WMI, "TaskFirmwareVersion", fw, sizeof fw) || !fw[0])
            strcpy_s(fw, sizeof fw, "1.0.0.0");
        if (!ver_parse(fw, v)) { v[0] = 1; v[1] = 0; v[2] = 0; v[3] = 0; }
        /* AMD fTPM builds read 3.9x.y.z.  Keep a plausible major and move the
         * minor, build and revision so the WMI strings and the live
         * TPM_PT_FIRMWARE_VERSION_1/2 pair both move together. */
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
            sp_log(SP_LOG_INFO, "tpm: live GetCapability/ReadPublic rewrite %s",
                   c->tpm_quote_key ? "+ EAC quote key rotation" : "(quote key kept)");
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

        /* Live half.  Without the driver the registry values still change, but
         * a direct TPM query would see the real key; report that. */
        memset(&h, 0, sizeof h);
        h.enabled = 1;
        h.flags = 3;                       /* GetCapability + ReadPublic */
        h.manufacturer = man;
        h.vendor1 = 0;                     /* vendor strings stay as reported */
        h.fw1 = ((uint32_t)v[0] << 16) | (uint32_t)v[1];
        h.fw2 = ((uint32_t)v[2] << 16) | (uint32_t)v[3];
        h.ek_type = 1;                     /* RSA-2048 */
        explen = get_le32(newpub + 8);
        if (explen < 1 || explen > 8) explen = 3;
        memcpy(h.ek_modulus, newpub + 24 + explen, 256);

        free(ek);

        if ((c->have_driver || sp_driver_ready()) &&
            sp_chan_tpm(&h, &rep, 4000) && rep.status >= 0) {
            sp_log(SP_LOG_OK,
                   "tpm: hook armed (stage 0x%02X), hardware properties spoofed",
                   rep.stage);
        } else {
            sp_log(SP_LOG_WARN,
                   "tpm: driver hook not armed - registry spoofed, live TPM still real");
        }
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
