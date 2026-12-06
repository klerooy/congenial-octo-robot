/* spoof_nic.c - network identity vector.
 *
 * The adapter's NetworkAddress value is the documented vendor hook: after it is
 * written and the device is restarted, the miniport reports that address as its
 * current (and, on the drivers used here, permanent) station address through
 * every path, including NDIS OIDs and GetAdaptersAddresses.  The packet path is
 * untouched.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <devguid.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "uuid.lib")

#define NET_CLASS_KEY \
    "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}"

typedef struct {
    char guid[64];
    char desc[256];
    char instance[512];
    char classpath[512];
    unsigned char mac[8];
} NIC;

static int find_net_class_key(const char* guid, char* out, DWORD cap) {
    char** names = NULL;
    unsigned count = 0, i;
    int found = 0;
    if (!sp_reg_enum_subkeys(NET_CLASS_KEY, &names, &count)) return 0;
    for (i = 0; i < count; ++i) {
        char path[512], val[128];
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", NET_CLASS_KEY, names[i]);
        if (sp_reg_get_str(path, "NetCfgInstanceId", val, sizeof val) &&
            _stricmp(val, guid) == 0) {
            strcpy_s(out, cap, path);
            found = 1;
            break;
        }
    }
    sp_reg_free_list(names, count);
    return found;
}

static int find_net_instance(const char* guid, char* out, DWORD cap) {
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DWORD i;
    int found = 0;
    set = SetupDiGetClassDevsA(&GUID_DEVCLASS_NET, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    dev.cbSize = sizeof dev;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
        HKEY k;
        char val[128] = {0};
        DWORD n = sizeof val, type = 0;
        k = SetupDiOpenDevRegKey(set, &dev, DICS_FLAG_GLOBAL, 0,
                                 DIREG_DRV, KEY_READ);
        if (k == INVALID_HANDLE_VALUE) continue;
        if (RegQueryValueExA(k, "NetCfgInstanceId", NULL, &type,
                             (LPBYTE)val, &n) == ERROR_SUCCESS &&
            _stricmp(val, guid) == 0) {
            if (SetupDiGetDeviceInstanceIdA(set, &dev, out, cap, NULL))
                found = 1;
        }
        RegCloseKey(k);
        if (found) break;
    }
    SetupDiDestroyDeviceInfoList(set);
    return found;
}

static int adapter_list(NIC* list, unsigned cap, unsigned* count) {
    ULONG size = 32 * 1024;
    IP_ADAPTER_ADDRESSES* buf;
    IP_ADAPTER_ADDRESSES* a;
    unsigned n = 0;
    DWORD rc = ERROR_BUFFER_OVERFLOW;
    WSADATA wsa;

    WSAStartup(MAKEWORD(2, 2), &wsa);
    buf = (IP_ADAPTER_ADDRESSES*)malloc(size);
    if (!buf) return 0;
    while (rc == ERROR_BUFFER_OVERFLOW) {
        rc = GetAdaptersAddresses(AF_UNSPEC,
                                  GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_DNS_SERVER,
                                  NULL, buf, &size);
        if (rc == ERROR_BUFFER_OVERFLOW) {
            IP_ADAPTER_ADDRESSES* nb = (IP_ADAPTER_ADDRESSES*)realloc(buf, size);
            if (!nb) { free(buf); return 0; }
            buf = nb;
        }
    }
    if (rc != ERROR_SUCCESS) { free(buf); return 0; }

    for (a = buf; a && n < cap; a = a->Next) {
        NIC item;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211)
            continue;
        if (a->PhysicalAddressLength != 6) continue;
        memset(&item, 0, sizeof item);
        strcpy_s(item.guid, sizeof item.guid, a->AdapterName);
        WideCharToMultiByte(CP_ACP, 0, a->Description, -1, item.desc,
                            sizeof item.desc, NULL, NULL);
        memcpy(item.mac, a->PhysicalAddress, 6);
        if (!find_net_class_key(item.guid, item.classpath, sizeof item.classpath))
            continue;
        {
            char tmp[256] = {0};
            if (sp_reg_get_str(item.classpath, "DriverDesc", tmp, sizeof tmp))
                strcpy_s(item.desc, sizeof item.desc, tmp);
        }
        find_net_instance(item.guid, item.instance, sizeof item.instance);
        list[n++] = item;
    }
    free(buf);
    *count = n;
    return n > 0;
}

static void mac_to_hex(const unsigned char* mac, char* out) {
    sprintf_s(out, 13, "%02X%02X%02X%02X%02X%02X",
              mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int sp_nic_apply(SP_CTX* c, int restore) {
    NIC list[16];
    unsigned count = 0, i, done = 0;
    sp_journal* j;

    (void)c;
    if (restore) {
        unsigned drift = 0;
        int n = sp_journal_revert(JV_NIC, c->force, &drift);
        if (n == -1) {
            sp_log(SP_LOG_WARN, "nic: no journal to restore");
            return 0;
        }
        if (n == -2) {
            sp_log(SP_LOG_ERR, "nic: one or more restore writes failed; journal kept");
            return 0;
        }
        if (drift && !c->force) {
            sp_log(SP_LOG_WARN,
                   "nic: %u value(s) drifted; journal kept (use --force)", drift);
            return 0;
        }
        if (adapter_list(list, 16, &count)) {
            for (i = 0; i < count; ++i)
                if (list[i].instance[0])
                    sp_restart_device(&GUID_DEVCLASS_NET, list[i].instance, 3000);
        }
        sp_journal_remove(JV_NIC);
        sp_log(SP_LOG_OK, "nic: restored %d value(s), drift=%u", n, drift);
        return 1;
    }

    if (!adapter_list(list, 16, &count)) {
        sp_log(SP_LOG_ERR, "nic: no wired/wireless adapter with a class key");
        return 0;
    }

    if (c->dry_run) {
        for (i = 0; i < count; ++i) {
            char oldmac[13], newmac[13];
            unsigned char nm[6];
            memcpy(nm, list[i].mac, 6);
            sp_id_reset_bytes(list[i].mac, 6);
            nm[3] = (unsigned char)sp_id32();
            nm[4] = (unsigned char)sp_id32();
            nm[5] = (unsigned char)sp_id32();
            nm[0] = (unsigned char)(nm[0] & 0xFE);   /* unicast */
            mac_to_hex(list[i].mac, oldmac);
            mac_to_hex(nm, newmac);
            sp_log(SP_LOG_INFO, "nic %s: %s -> %s", list[i].desc, oldmac, newmac);
        }
        return 1;
    }

    j = sp_journal_begin(JV_NIC);
    if (!j) return 0;

    for (i = 0; i < count; ++i) {
        NIC* n = &list[i];
        char oldhex[13], newhex[13];
        unsigned char nm[6];
        unsigned char* oldv = NULL;
        DWORD oldlen = 0, oldtype = 0;
        int had;

        /* Keep the vendor OUI and randomize the device part.  A locally
         * administered bit (0x02) is what virtual adapters use, and games flag
         * it, so the address stays globally administered and unicast. */
        memcpy(nm, n->mac, 6);
        sp_id_reset_bytes(n->mac, 6);
        nm[3] = (unsigned char)sp_id32();
        nm[4] = (unsigned char)sp_id32();
        nm[5] = (unsigned char)sp_id32();
        nm[0] = (unsigned char)(nm[0] & 0xFE);
        mac_to_hex(nm, newhex);
        mac_to_hex(n->mac, oldhex);
        had = sp_reg_get(n->classpath, "NetworkAddress", &oldtype, &oldv, &oldlen);
        if (!sp_reg_set_str(n->classpath, "NetworkAddress", newhex)) {
            sp_log(SP_LOG_ERR, "nic %s: NetworkAddress write failed (%lu)",
                   n->desc, GetLastError());
            free(oldv);
            continue;
        }
        sp_journal_reg(j, n->classpath, "NetworkAddress", REG_SZ,
                       oldv, oldlen, !had, newhex, (DWORD)strlen(newhex) + 1);
        free(oldv);
        sp_log(SP_LOG_OK, "nic %s: %s -> %s", n->desc,
               had ? oldhex : "(absent)", newhex);
        if (n->instance[0]) {
            if (!sp_restart_device(&GUID_DEVCLASS_NET, n->instance, 4000))
                sp_log(SP_LOG_WARN, "nic %s: device restart failed", n->desc);
        }
        ++done;
    }

    if (!done) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "nic: nothing applied");
        return 0;
    }
    if (!sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "nic: journal write failed");
        return 0;
    }
    sp_log(SP_LOG_OK, "nic: %u adapter(s) changed", done);
    return 1;
}

int sp_nic_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_NIC);
    unsigned spoofed = 0, original = 0, changed = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "nic: no journal to verify"); return 0; }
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
           "nic: SPOOFED=%u ORIGINAL=%u CHANGED=%u", spoofed, original, changed);
    return (int)(original + changed);
}
