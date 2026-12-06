/* spoof_winid.c - Windows identity vector.
 *
 * MachineGuid, ProductId, the SQM machine id and the install timestamps are
 * written under their canonical keys and journaled.  Each consumer reads the
 * registry value directly; no service cache is rewritten here.
 *
 * Machine SID rotation is deliberately not attempted: changing the account
 * domain SID without rewriting every account SID and the ACLs that contain it
 * leaves a machine whose local logins no longer resolve.  The flag is accepted
 * and reported, not half-applied.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#define CV_KEY "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"

static int journal_str(sp_journal* j, const char* path, const char* name,
                       const char* value) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    int had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    int ok;
    if (!sp_reg_set_str(path, name, value)) { free(old); return 0; }
    ok = sp_journal_reg(j, path, name, REG_SZ, old, oldlen, !had, value,
                        (DWORD)strlen(value) + 1);
    free(old);
    return ok;
}

int sp_winid_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    unsigned done = 0;

    if (restore) {
        unsigned drift = 0;
        int n = sp_journal_revert(JV_WINID, c->force, &drift);
        if (n == -1) { sp_log(SP_LOG_WARN, "winid: no journal to restore"); return 0; }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "winid: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "winid: %u value(s) drifted; journal kept (use --force)", drift);
            return 0;
        }
        sp_log(SP_LOG_OK, "winid: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    j = sp_journal_begin(JV_WINID);
    if (!j) return 0;

    {
        char guid[40];
        char sqm[44];
        sp_id_reset("winid-machine");
        sp_guid(guid);
        _snprintf_s(sqm, sizeof sqm, _TRUNCATE, "{%s}", guid);
        {
            unsigned i;
            for (i = 0; sqm[i]; ++i)
                if (sqm[i] >= 'a' && sqm[i] <= 'f') sqm[i] = (char)(sqm[i] - 32);
        }
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "winid: MachineGuid -> %s", guid);
        } else {
            if (journal_str(j, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
                            guid)) {
                sp_log(SP_LOG_OK, "winid: MachineGuid -> %s", guid);
                ++done;
            }
            if (journal_str(j, "SOFTWARE\\Microsoft\\SQMClient", "MachineId",
                            sqm)) {
                sp_log(SP_LOG_OK, "winid: SQM MachineId -> %s", sqm);
                ++done;
            }
        }
    }

    {
        char pid[40];
        sp_id_reset("winid-productid");
        _snprintf_s(pid, sizeof pid, _TRUNCATE, "00330-%05u-%05u-AA%03u",
                    sp_id32() % 100000u, sp_id32() % 100000u,
                    sp_id32() % 1000u);
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "winid: ProductId -> %s", pid);
        } else if (journal_str(j, CV_KEY, "ProductId", pid)) {
            sp_log(SP_LOG_OK, "winid: ProductId -> %s", pid);
            ++done;
        }
    }

    {
        /* InstallDate is seconds since 1970; InstallTime is FILETIME.  Keep
         * them describing the same moment. */
        DWORD olddate = 0, date;
        uint64_t oldtime = 0, ftime;
        DWORD now = (DWORD)(time(NULL));
        DWORD off;
        int have_old = sp_reg_get_dword(CV_KEY, "InstallDate", &olddate);
        sp_id_reset("winid-installdate");
        off = (DWORD)(90u * 24 * 3600) + (sp_id32() % (365u * 24 * 3600));
        /* Prefer the live value as the base so the fake install date does not
         * drift forward every time apply runs. */
        if (have_old && olddate > off + 86400u)
            date = olddate - off;
        else
            date = now - off;
        ftime = ((uint64_t)date * 10000000ull) + 116444736000000000ull;
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "winid: InstallDate -> %lu", (unsigned long)date);
        } else {
            int had = sp_reg_get_dword(CV_KEY, "InstallDate", &olddate);
            if (sp_reg_set_dword(CV_KEY, "InstallDate", date)) {
                sp_journal_reg(j, CV_KEY, "InstallDate", REG_DWORD,
                               &olddate, 4, !had, &date, 4);
                ++done;
            }
            if (sp_reg_get_qword(CV_KEY, "InstallTime", &oldtime)) {
                if (sp_reg_set_qword(CV_KEY, "InstallTime", ftime)) {
                    sp_journal_reg(j, CV_KEY, "InstallTime", REG_QWORD,
                                   &oldtime, 8, 0, &ftime, 8);
                    ++done;
                }
            }
        }
    }

    if (c->machine_sid)
        sp_log(SP_LOG_WARN, "winid: machine SID rotation is not applied by this build");

    if (c->dry_run) { sp_journal_abort(j); return 1; }
    if (!done) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "winid: nothing applied");
        return 0;
    }
    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "winid: journal write failed");
        return 0;
    }
    return 1;
}

int sp_winid_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_WINID);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "winid: no journal to verify"); return 0; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        unsigned char* live = NULL;
        DWORD livelen = 0, livetype = 0;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (!sp_reg_get(path, val, &livetype, &live, &livelen)) {
            if (absent) ++original; else ++changed;
            continue;
        }
        if (livelen == newlen && memcmp(live, newv, newlen) == 0) ++spoofed;
        else if (livelen == oldlen && oldlen && memcmp(live, oldv, oldlen) == 0) ++original;
        else ++changed;
        free(live);
    }
    sp_journal_close(j);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "winid: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}
