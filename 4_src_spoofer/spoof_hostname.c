/* spoof_hostname.c - Windows computer name vector.
 *
 * Environment.MachineName and SystemInfo.deviceName both return the hostname.
 * Sentry uses it for GetMachineNameInstallationId(); DevToDev sends it as
 * deviceName.  The registry values are written directly and SetComputerNameExA
 * is called so the API agrees; a reboot is required for every consumer that
 * caches the name at startup.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TCPIP_KEY  "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters"
#define CN_KEY     "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName"

static void gen_hostname(char* out, size_t cap, const char* current) {
    static const char* prefixes[] = {
        "DESKTOP", "PC", "WIN", "HOME", "WS", "LAPTOP"
    };
    unsigned tries;
    sp_id_reset(current && current[0] ? current : "hostname");
    for (tries = 0; tries < 16; ++tries) {
        unsigned pick = sp_id32() % (sizeof prefixes / sizeof prefixes[0]);
        unsigned num = sp_id32() % 900000u + 100000u;
        _snprintf_s(out, cap, _TRUNCATE, "%s-%06u", prefixes[pick], num);
        if (!current || _stricmp(out, current) != 0) return;
    }
}

static int journal_old_hostname(char* out, size_t cap) {
    sp_journal* j = sp_journal_open(JV_HOSTNAME);
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent, found = 0;

    if (!j) return 0;
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                          &absent, &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        if (kind != SP_JK_REG || absent || !oldv || !oldlen) continue;
        strcpy_s(full, sizeof full, name);
        if (!sp_journal_parts(full, &path, &val)) continue;
        if (strcmp(path, CN_KEY) != 0 || strcmp(val, "ComputerName") != 0)
            continue;
        if (oldlen >= cap) oldlen = (DWORD)cap - 1;
        memcpy(out, oldv, oldlen);
        out[oldlen] = 0;
        found = 1;
        break;
    }
    sp_journal_close(j);
    return found;
}

static int set_string(sp_journal* j, const char* path, const char* name,
                      const char* value) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    DWORD newlen = (DWORD)strlen(value) + 1;
    DWORD type;
    int had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    int ok;

    type = (had && oldtype == REG_EXPAND_SZ) ? REG_EXPAND_SZ : REG_SZ;
    ok = sp_reg_set(path, name, type, value, newlen);
    if (ok)
        sp_journal_reg(j, path, name, type, old, oldlen, !had, value, newlen);
    free(old);
    return ok;
}

int sp_hostname_apply(SP_CTX* c, int restore) {
    sp_journal* j;
    char current[256] = "";
    DWORD current_len = sizeof current;

    if (restore) {
        char oldname[256] = "";
        unsigned drift = 0;
        int n;

        if (journal_old_hostname(oldname, sizeof oldname) && oldname[0]) {
            if (!SetComputerNameExA(ComputerNamePhysicalDnsHostname, oldname))
                sp_log(SP_LOG_WARN,
                       "hostname: SetComputerNameExA(\"%s\") failed (%lu)",
                       oldname, GetLastError());
        }
        n = sp_journal_revert(JV_HOSTNAME, 1, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "hostname: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR,
                   "hostname: one or more restore writes failed; journal kept");
            return 0;
        }
        /* SetComputerNameExA makes Windows rewrite Tcpip\Parameters\Hostname
         * and NV Hostname, so a value that no longer matches the journaled
         * "new" string is an OS normalisation, not a user edit.  Always settle
         * the journal back to the original instead of leaving it behind and
         * blocking the next apply. */
        if (drift)
            sp_log(SP_LOG_INFO,
                   "hostname: %u OS-normalised value(s) forced back to the original",
                   drift);
        sp_log(SP_LOG_OK, "hostname: restored %d value(s), drift=%u", n, drift);
        sp_log(SP_LOG_WARN, "hostname: reboot required for full effect");
        return 1;
    }

    GetComputerNameA(current, &current_len);

    if (c->dry_run) {
        char newname[256];
        gen_hostname(newname, sizeof newname, current);
        sp_log(SP_LOG_INFO, "hostname: \"%s\" -> \"%s\"",
               current[0] ? current : "(unknown)", newname);
        return 1;
    }

    j = sp_journal_begin(JV_HOSTNAME);
    if (!j) return 0;

    {
        char newname[256];
        unsigned done = 0;
        gen_hostname(newname, sizeof newname, current);

        if (set_string(j, CN_KEY, "ComputerName", newname)) ++done;
        if (set_string(j, TCPIP_KEY, "Hostname", newname)) ++done;
        if (set_string(j, TCPIP_KEY, "NV Hostname", newname)) ++done;

        if (!done) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "hostname: nothing applied");
            return 0;
        }
        if (!sp_journal_commit(j)) {
            sp_journal_abort(j);
            sp_log(SP_LOG_ERR, "hostname: journal write failed");
            return 0;
        }
        if (!SetComputerNameExA(ComputerNamePhysicalDnsHostname, newname)) {
            sp_log(SP_LOG_WARN,
                   "hostname: SetComputerNameExA(\"%s\") failed (%lu); registry "
                   "values were written, reboot still applies them",
                   newname, GetLastError());
        }
        sp_log(SP_LOG_OK, "hostname: \"%s\" -> \"%s\"",
               current[0] ? current : "(unknown)", newname);
        sp_log(SP_LOG_WARN, "hostname: REBOOT REQUIRED for full effect");
    }
    return 1;
}

int sp_hostname_verify(SP_CTX* c) {
    unsigned spoofed = 0, original = 0, changed = 0;
    (void)c;
    if (!sp_journal_exists(JV_HOSTNAME)) {
        sp_log(SP_LOG_WARN, "hostname: no journal to verify");
        return 0;
    }
    sp_journal_verify(JV_HOSTNAME, &spoofed, &original, &changed);
    sp_log(spoofed ? SP_LOG_OK : SP_LOG_WARN,
           "hostname: SPOOFED=%u ORIGINAL=%u CHANGED=%u",
           spoofed, original, changed);
    if (original + changed) return (int)(original + changed);

    /* The registry is already the new name, but the running kernel keeps the
     * old one until the next boot.  Preflight must not call that ready. */
    {
        char active[256] = "", configured[256] = "";
        DWORD len = sizeof active;
        GetComputerNameA(active, &len);
        if (sp_reg_get_str(CN_KEY, "ComputerName", configured, sizeof configured) &&
            _stricmp(active, configured) != 0) {
            sp_log(SP_LOG_WARN,
                   "hostname: active \"%s\" != configured \"%s\"; reboot required",
                   active[0] ? active : "(unknown)", configured);
            return 1;
        }
    }
    return 0;
}
