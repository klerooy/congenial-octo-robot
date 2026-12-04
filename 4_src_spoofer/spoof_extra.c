/* spoof_extra.c - additional registry-based fingerprint vectors.
 *
 * These identifiers are read by Windows telemetry, crash reporters and game
 * SDKs alongside the primary HWID vectors.  Every write is a registry value
 * with a journal entry, so restore is exact.  All keys are optional: a value
 * that does not exist is skipped rather than created.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CV_KEY    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define WU_KEY    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate"
#define IDCFG_KEY "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001"

static int jstr(sp_journal* j, const char* path, const char* name,
                const char* value) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    DWORD type;
    DWORD newlen = (DWORD)strlen(value) + 1;
    int had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    int ok;

    if (!had) { free(old); return 0; }      /* optional value: leave it absent */
    type = (oldtype == REG_EXPAND_SZ) ? REG_EXPAND_SZ : REG_SZ;
    ok = sp_reg_set(path, name, type, value, newlen);
    if (ok)
        sp_journal_reg(j, path, name, type, old, oldlen, !had, value, newlen);
    free(old);
    return ok;
}

static int jbin(sp_journal* j, const char* path, const char* name,
                const void* value, DWORD len) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    int had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    int ok;
    if (!had) { free(old); return 0; }      /* optional value: leave it absent */
    ok = sp_reg_set(path, name, REG_BINARY, value, len);
    if (ok)
        sp_journal_reg(j, path, name, REG_BINARY, old, oldlen, 0, value, len);
    free(old);
    return ok;
}

int sp_extra_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    unsigned done = 0;

    if (restore) {
        unsigned drift = 0;
        int n = sp_journal_revert(JV_EXTRA, c->force, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "extra: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "extra: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "extra: %u value(s) drifted; journal kept (use --force)", drift);
            return 0;
        }
        sp_log(SP_LOG_OK, "extra: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    if (c->dry_run) {
        sp_log(SP_LOG_INFO,
               "extra: rotate HwProfileGuid/BuildGUID/SusClientId/InstallationID "
               "where present");
        sp_log(SP_LOG_INFO,
               "extra: SusClientIdValidation -> random 64 bytes where present");
        sp_log(SP_LOG_INFO,
               "extra: ComputerHardwareId -> new GUID where present");
        return 1;
    }

    j = sp_journal_begin(JV_EXTRA);
    if (!j) return 0;

    {
        char guid[40];
        sp_guid(guid);
        if (jstr(j, IDCFG_KEY, "HwProfileGuid", guid)) {
            sp_log(SP_LOG_OK, "extra: HwProfileGuid -> %s", guid);
            ++done;
        }
    }
    {
        char guid[40];
        sp_guid(guid);
        if (jstr(j, CV_KEY, "BuildGUID", guid)) {
            sp_log(SP_LOG_OK, "extra: BuildGUID -> %s", guid);
            ++done;
        }
    }
    {
        char guid[40];
        sp_guid(guid);
        if (jstr(j, WU_KEY, "SusClientId", guid)) {
            sp_log(SP_LOG_OK, "extra: SusClientId -> %s", guid);
            ++done;
        }
    }
    {
        unsigned char buf[64];
        sp_random(buf, sizeof buf);
        if (jbin(j, WU_KEY, "SusClientIdValidation", buf, sizeof buf)) {
            sp_log(SP_LOG_OK, "extra: SusClientIdValidation rotated");
            ++done;
        }
    }
    {
        char id[40];
        _snprintf_s(id, sizeof id, _TRUNCATE, "%08X-%04X-%04X-%04X-%012X",
                    sp_rand32(), sp_rand32() & 0xFFFF, sp_rand32() & 0xFFFF,
                    sp_rand32() & 0xFFFF, sp_rand32());
        if (jstr(j, CV_KEY, "InstallationID", id)) {
            sp_log(SP_LOG_OK, "extra: InstallationID -> %s", id);
            ++done;
        }
    }
    {
        unsigned char* old = NULL;
        DWORD oldlen = 0, oldtype = 0;
        char guid[40];
        int had = sp_reg_get(CV_KEY, "ComputerHardwareId", &oldtype, &old, &oldlen);
        if (had && oldlen > 0) {
            sp_guid(guid);
            if (jstr(j, CV_KEY, "ComputerHardwareId", guid)) {
                sp_log(SP_LOG_OK, "extra: ComputerHardwareId -> %s", guid);
                ++done;
            }
        }
        free(old);
    }

    if (!done) {
        sp_journal_abort(j);
        sp_log(SP_LOG_WARN, "extra: nothing applied (optional keys are absent)");
        return 1;               /* not an error: these keys are optional */
    }
    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "extra: journal write failed");
        return 0;
    }
    return 1;
}

int sp_extra_verify(SP_CTX* c) {
    unsigned spoofed = 0, original = 0, changed = 0;
    (void)c;
    if (!sp_journal_exists(JV_EXTRA)) {
        sp_log(SP_LOG_WARN, "extra: no journal to verify");
        return 0;
    }
    sp_journal_verify(JV_EXTRA, &spoofed, &original, &changed);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "extra: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    return (int)(original + changed);
}
