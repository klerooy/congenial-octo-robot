/* spoof_extra.c - additional registry-based fingerprint vectors.
 *
 * These identifiers are read by Windows telemetry, crash reporters and game
 * SDKs alongside the primary HWID vectors.  Every write is a registry value
 * with a journal entry, so restore is exact.  All keys are optional: a value
 * that does not exist is skipped rather than created.
 *
 * Covered here:
 *   Control\SystemInformation   - the BIOS strings Windows caches for
 *                                 telemetry plus ComputerHardwareId(s), which
 *                                 several SDKs hash as a device id.
 *   HARDWARE\...\CentralProcessor\<n> - the ProcessorNameString WMI reports.
 *                                 CPUID itself is still real; see preflight.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <intrin.h>

#define CV_KEY      "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define WU_KEY      "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate"
#define IDCFG_KEY   "SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001"
#define SYSINFO_KEY "SYSTEM\\CurrentControlSet\\Control\\SystemInformation"
#define HWCFG_ROOT  "SYSTEM\\HardwareConfig"
#define HWCFG_CUR   "SYSTEM\\HardwareConfig\\Current"
#define CPU_ROOT    "HARDWARE\\DESCRIPTION\\System\\CentralProcessor"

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

/* Same as jstr, but skips the write when the live value already matches.
 * Returns 1 when written, 0 when absent/already correct, -1 on write error. */
static int jstr_diff(sp_journal* j, const char* path, const char* name,
                     const char* value) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    DWORD type, newlen;
    int had, r = 0;

    had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    if (!had) { free(old); return 0; }
    if (oldlen && (oldtype == REG_SZ || oldtype == REG_EXPAND_SZ) &&
        strcmp((const char*)old, value) == 0) {
        free(old);
        return 0;
    }
    type = (oldtype == REG_EXPAND_SZ) ? REG_EXPAND_SZ : REG_SZ;
    newlen = (DWORD)strlen(value) + 1;
    if (sp_reg_set(path, name, type, value, newlen)) {
        sp_journal_reg(j, path, name, type, old, oldlen, 0, value, newlen);
        r = 1;
    } else {
        r = -1;
    }
    free(old);
    return r;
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

/* Replace a REG_MULTI_SZ value and journal the previous list. */
static int jmulti(sp_journal* j, const char* path, const char* name,
                  const char* const* items, unsigned n) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    size_t len = 1;
    unsigned char* buf;
    unsigned char* p;
    unsigned i;
    int had, ok;

    for (i = 0; i < n; ++i) len += strlen(items[i]) + 1;
    buf = (unsigned char*)calloc(1, len);
    if (!buf) return 0;
    p = buf;
    for (i = 0; i < n; ++i) {
        size_t l = strlen(items[i]) + 1;
        memcpy(p, items[i], l);
        p += l;
    }
    had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    if (!had) { free(old); free(buf); return 0; }
    ok = sp_reg_set(path, name, REG_MULTI_SZ, buf, (DWORD)len);
    if (ok)
        sp_journal_reg(j, path, name, REG_MULTI_SZ, old, oldlen, 0, buf,
                       (DWORD)len);
    free(old);
    free(buf);
    return ok;
}

/* Replace every identity token in a HardwareConfig\ComputerIds string.  The
 * value names are GUID hashes of the original SMBIOS record and cannot be
 * recomputed here, but the REG_SZ data is a plain "Vendor&Family&Product&..."
 * copy of that record, which is what a scanner can read. */
typedef struct {
    const char* from;
    const char* to;
} HW_TOK;

static void replace_tokens(const char* in, char* out, size_t cap,
                           const HW_TOK* tok, unsigned n) {
    size_t o = 0;
    const char* p = in;
    while (*p && o + 1 < cap) {
        unsigned i, best = n;
        size_t best_len = 0;
        for (i = 0; i < n; ++i) {
            size_t l = strlen(tok[i].from);
            if (l > best_len && strncmp(p, tok[i].from, l) == 0) {
                best = i;
                best_len = l;
            }
        }
        if (best != n) {
            size_t rl = strlen(tok[best].to);
            if (o + rl >= cap) rl = cap - o - 1;
            memcpy(out + o, tok[best].to, rl);
            o += rl;
            p += best_len;
        } else {
            out[o++] = *p++;
        }
    }
    out[o] = 0;
}

/* Same as jmulti, but skip the write (and journal entry) when the live list is
 * already identical.  Returns 1 written, 0 unchanged/absent, -1 write error. */
static int jmulti_diff(sp_journal* j, const char* path, const char* name,
                       const char* const* items, unsigned n) {
    unsigned char* old = NULL;
    DWORD oldlen = 0, oldtype = 0;
    size_t len = 1;
    unsigned char* buf;
    unsigned char* p;
    unsigned i;
    int had, r = 0;

    for (i = 0; i < n; ++i) len += strlen(items[i]) + 1;
    buf = (unsigned char*)calloc(1, len);
    if (!buf) return -1;
    p = buf;
    for (i = 0; i < n; ++i) {
        size_t l = strlen(items[i]) + 1;
        memcpy(p, items[i], l);
        p += l;
    }
    had = sp_reg_get(path, name, &oldtype, &old, &oldlen);
    if (!had) { free(old); free(buf); return 0; }
    if (oldtype == REG_MULTI_SZ && oldlen == (DWORD)len &&
        memcmp(old, buf, len) == 0) {
        free(old);
        free(buf);
        return 0;
    }
    if (sp_reg_set(path, name, REG_MULTI_SZ, buf, (DWORD)len)) {
        if (sp_journal_reg(j, path, name, REG_MULTI_SZ, old, oldlen, 0, buf,
                           (DWORD)len))
            r = 1;
        else
            r = -1;
    } else {
        r = -1;
    }
    free(old);
    free(buf);
    return r;
}

/* Patch Control\HardwareConfig's SystemBiosVersion list.  Windows copies the
 * boot-time multi-string here, so the original BIOS version survives every
 * other view until this list is edited too. */
static int patch_hwcfg_biosver(sp_journal* j, const char* key,
                               const char* old_ver, const char* new_ver) {
    unsigned char* raw = NULL;
    DWORD len = 0, type = 0;
    char* copy;
    char* items[32];
    unsigned n = 0, i, target = 0xFFFFFFFFu;
    size_t off;
    int r;

    if (!old_ver[0] || !new_ver[0]) return 0;
    if (!sp_reg_get(key, "SystemBiosVersion", &type, &raw, &len) ||
        type != REG_MULTI_SZ || len < 2 || !raw) {
        free(raw);
        return 0;
    }
    copy = (char*)malloc(len + 1);
    if (!copy) { free(raw); return 0; }
    memcpy(copy, raw, len);
    copy[len] = 0;
    for (off = 0; off < len && copy[off] && n < 32; ) {
        size_t l = strlen(copy + off);
        items[n++] = copy + off;
        off += l + 1;
    }
    for (i = 0; i < n; ++i) {
        if (strcmp(items[i], old_ver) == 0) {
            target = i;
            break;
        }
    }
    if (target == 0xFFFFFFFFu) {
        for (i = 0; i < n; ++i) {
            if (strcmp(items[i], new_ver) == 0) {
                free(copy);
                free(raw);
                return 0;       /* already spoofed */
            }
        }
        if (n < 2) { free(copy); free(raw); return 0; }
        target = 1;             /* AMI layout: middle entry is the version */
    }
    if (strcmp(items[target], new_ver) == 0) {
        free(copy);
        free(raw);
        return 0;
    }
    items[target] = (char*)new_ver;
    r = jmulti_diff(j, key, "SystemBiosVersion", (const char* const*)items, n);
    if (r > 0)
        sp_log(SP_LOG_OK, "extra: %s\\SystemBiosVersion [%u] -> \"%s\"",
               strstr(key, "Current") ? "HardwareConfig\\Current" :
               "HardwareConfig\\profile", target, new_ver);
    free(copy);
    free(raw);
    return r > 0 ? 1 : (r < 0 ? -1 : 0);
}

static int patch_hwcfg_computer_ids(sp_journal* j, const char* key,
                                    const HW_TOK* tok, unsigned ntok,
                                    unsigned* done) {
    char path[MAX_PATH * 2];
    HKEY k;
    DWORD nvals = 0, i;
    int opened;

    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\ComputerIds", key);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return 0;
    opened = RegQueryInfoKeyA(k, NULL, NULL, NULL, NULL, NULL, NULL, &nvals,
                              NULL, NULL, NULL, NULL) == ERROR_SUCCESS;
    if (opened) {
        for (i = 0; i < nvals; ++i) {
            char name[256];
            DWORD c = sizeof name;
            if (RegEnumValueA(k, i, name, &c, NULL, NULL, NULL, NULL) !=
                ERROR_SUCCESS)
                continue;
            {
                unsigned char* raw = NULL;
                DWORD rtype = 0, rlen = 0;
                char neu[1024];
                if (!sp_reg_get(path, name, &rtype, &raw, &rlen)) continue;
                if ((rtype == REG_SZ || rtype == REG_EXPAND_SZ) && raw) {
                    replace_tokens((const char*)raw, neu, sizeof neu, tok,
                                   ntok);
                    if (strcmp(neu, (const char*)raw) != 0) {
                        if (jstr_diff(j, path, name, neu) > 0) {
                            sp_log(SP_LOG_OK,
                                   "extra: %s\\ComputerIds\\%s rewritten",
                                   strstr(key, "Current") ? "HardwareConfig\\Current"
                                                          : "HardwareConfig\\profile",
                                   name);
                            ++*done;
                        }
                    }
                }
                free(raw);
            }
        }
    }
    RegCloseKey(k);
    return opened ? 1 : 0;
}

/* HKLM\SYSTEM\HardwareConfig\Current and the stored profile keys keep a
 * persistent, boot-time copy of the SMBIOS identity.  Windows uses it for
 * telemetry and some SDK device ids; a scanner can read the original model and
 * BIOS version straight out of it long after every primary view is spoofed. */
static int patch_hwcfg_key(sp_journal* j, const char* key, unsigned* done) {
    SP_FW_ID fw;
    char old_sm[160] = "", old_sp[160] = "", old_sv[160] = "", old_ss[160] = "";
    char old_sf[160] = "", old_bm[160] = "", old_bp[160] = "", old_bs[160] = "";
    char old_bio[160] = "", old_bv[160] = "", old_bd[160] = "";
    struct { const char* name; const char* old; const char* neu; } map[10];
    HW_TOK tok[12];
    unsigned ntok = 0, k;
    int r, any = 0;

    if (!sp_smbios_read_id(&fw)) return 0;
    sp_reg_get_str(key, "SystemManufacturer", old_sm, sizeof old_sm);
    sp_reg_get_str(key, "SystemProductName", old_sp, sizeof old_sp);
    sp_reg_get_str(key, "SystemVersion", old_sv, sizeof old_sv);
    sp_reg_get_str(key, "SystemSKU", old_ss, sizeof old_ss);
    sp_reg_get_str(key, "SystemFamily", old_sf, sizeof old_sf);
    sp_reg_get_str(key, "BaseBoardManufacturer", old_bm, sizeof old_bm);
    sp_reg_get_str(key, "BaseBoardProduct", old_bp, sizeof old_bp);
    sp_reg_get_str(key, "BIOSVendor", old_bio, sizeof old_bio);
    sp_reg_get_str(key, "BIOSVersion", old_bv, sizeof old_bv);
    sp_reg_get_str(key, "BIOSReleaseDate", old_bd, sizeof old_bd);

#define HW_TOK_ADD(o, n) do { \
        if ((o)[0] && (n)[0] && strcmp((o), (n)) != 0) { \
            tok[ntok].from = (o); tok[ntok].to = (n); ++ntok; \
        } \
    } while (0)
    HW_TOK_ADD(old_bio, fw.bios_vendor);
    HW_TOK_ADD(old_sm, fw.sys_manufacturer);
    HW_TOK_ADD(old_bm, fw.board_manufacturer);
    HW_TOK_ADD(old_bp, fw.board_product);
    HW_TOK_ADD(old_bd, fw.bios_date);
    HW_TOK_ADD(old_ss, fw.sys_sku);
    HW_TOK_ADD(old_sf, fw.sys_family);
    HW_TOK_ADD(old_sp, fw.sys_product);
    HW_TOK_ADD(old_bv, fw.bios_version);
    HW_TOK_ADD(old_sv, fw.sys_version);
#undef HW_TOK_ADD

    map[0].name = "SystemManufacturer"; map[0].old = old_sm; map[0].neu = fw.sys_manufacturer;
    map[1].name = "SystemProductName";  map[1].old = old_sp; map[1].neu = fw.sys_product;
    map[2].name = "SystemVersion";      map[2].old = old_sv; map[2].neu = fw.sys_version;
    map[3].name = "SystemSKU";          map[3].old = old_ss; map[3].neu = fw.sys_sku;
    map[4].name = "SystemFamily";       map[4].old = old_sf; map[4].neu = fw.sys_family;
    map[5].name = "BaseBoardManufacturer"; map[5].old = old_bm; map[5].neu = fw.board_manufacturer;
    map[6].name = "BaseBoardProduct";   map[6].old = old_bp; map[6].neu = fw.board_product;
    map[7].name = "BIOSVendor";         map[7].old = old_bio; map[7].neu = fw.bios_vendor;
    map[8].name = "BIOSVersion";        map[8].old = old_bv; map[8].neu = fw.bios_version;
    map[9].name = "BIOSReleaseDate";    map[9].old = old_bd; map[9].neu = fw.bios_date;

    for (k = 0; k < sizeof map / sizeof map[0]; ++k) {
        if (!map[k].neu[0] || !map[k].old[0] ||
            strcmp(map[k].old, map[k].neu) == 0)
            continue;
        r = jstr_diff(j, key, map[k].name, map[k].neu);
        if (r > 0) {
            sp_log(SP_LOG_OK, "extra: %s\\%s -> \"%s\"",
                   strstr(key, "Current") ? "HardwareConfig\\Current"
                                          : "HardwareConfig\\profile",
                   map[k].name, map[k].neu);
            ++*done;
            any = 1;
        } else if (r < 0) {
            sp_log(SP_LOG_WARN, "extra: %s\\%s write failed",
                   strstr(key, "Current") ? "HardwareConfig\\Current"
                                          : "HardwareConfig\\profile",
                   map[k].name);
        }
    }
    r = patch_hwcfg_biosver(j, key, old_bv, fw.bios_version);
    if (r > 0) { ++*done; any = 1; }
    else if (r < 0) any = -1;
    /* The tokens must be applied before the values above are used again, but
     * the ComputerIds data still holds the originals, so its own pass uses the
     * captured old values. */
    if (ntok && old_bp[0] && patch_hwcfg_computer_ids(j, key, tok, ntok, done))
        any = 1;
    return any;
}

static void guid_braced(char out[42]) {
    char g[40];
    sp_guid(g);
    _snprintf_s(out, 42, _TRUNCATE, "{%s}", g);
}

/* True when the live (possibly space-padded) CPU name already is `cand`. */
static int cpu_name_is(const char* current, const char* cand) {
    size_t l = strlen(cand);
    if (!current) return 0;
    return _strnicmp(current, cand, l) == 0 &&
           (current[l] == 0 || current[l] == ' ');
}

/* Pick a plausible replacement within the same vendor.  The 5000-series list
 * shares family 25 model 33 with the installed 5700X, so the cached name stays
 * consistent with the Identifier value that is left untouched. */
static void pick_cpu_name(const char* current, char* out, size_t cap) {
    static const char* amd[] = {
        "AMD Ryzen 5 5600X 6-Core Processor",
        "AMD Ryzen 7 5700X 8-Core Processor",
        "AMD Ryzen 7 5800X 8-Core Processor",
        "AMD Ryzen 9 5900X 12-Core Processor",
        "AMD Ryzen 9 5950X 16-Core Processor"
    };
    static const char* intel[] = {
        "Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz",
        "Intel(R) Core(TM) i9-10900K CPU @ 3.70GHz",
        "Intel(R) Core(TM) i5-11600K CPU @ 3.90GHz"
    };
    const char** list = amd;
    unsigned n = sizeof amd / sizeof amd[0];
    unsigned i, pick;

    if (current && (strstr(current, "Intel") || strstr(current, "GenuineIntel"))) {
        list = intel;
        n = sizeof intel / sizeof intel[0];
    }
    sp_id_reset(current && current[0] ? current : "cpu");
    pick = sp_id32() % n;
    for (i = 0; i < n; ++i) {
        const char* cand = list[(pick + i) % n];
        if (!cpu_name_is(current, cand)) {
            strcpy_s(out, cap, cand);
            return;
        }
    }
    strcpy_s(out, cap, list[0]);
}

/* Rewrite ProcessorNameString in every CentralProcessor subkey.  j may be NULL
 * for a dry run, in which case only the plan is logged. */
static unsigned apply_cpu_mirror(sp_journal* j, int dry_run) {
    char** subs = NULL;
    unsigned n = 0, i, changed = 0;
    char replacement[128] = "";
    int have_name = 0;

    if (!sp_reg_enum_subkeys(CPU_ROOT, &subs, &n) || !n) return 0;
    for (i = 0; i < n; ++i) {
        char path[512];
        char cur[256] = "";
        int r;
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", CPU_ROOT, subs[i]);
        if (!sp_reg_get_str(path, "ProcessorNameString", cur, sizeof cur) ||
            !cur[0])
            continue;
        if (!have_name) {
            pick_cpu_name(cur, replacement, sizeof replacement);
            have_name = 1;
        }
        if (dry_run) {
            if (!cpu_name_is(cur, replacement))
                sp_log(SP_LOG_INFO,
                       "extra: CPU\\%s ProcessorNameString \"%s\" -> \"%s\"",
                       subs[i], cur, replacement);
            continue;
        }
        r = jstr_diff(j, path, "ProcessorNameString", replacement);
        if (r > 0) {
            sp_log(SP_LOG_OK,
                   "extra: CPU\\%s ProcessorNameString -> \"%s\"",
                   subs[i], replacement);
            ++changed;
        } else if (r < 0) {
            sp_log(SP_LOG_WARN, "extra: CPU\\%s ProcessorNameString write failed",
                   subs[i]);
        }
    }
    sp_reg_free_list(subs, n);
    return changed;
}

/* Read-only preflight report: CPUID still returns the physical processor even
 * after the registry mirror is written.  A reader that executes CPUID sees the
 * real brand string while WMI shows the mirrored one, which is a mismatch. */
int sp_cpu_residual_report(void) {
    int regs[4];
    char brand[49];
    char* p = brand;
    char cur[256] = "";
    char ident[256] = "";
    char vendor[64] = "";
    unsigned i;

    brand[0] = 0;
    __cpuid(regs, 0);
    memcpy(vendor, &regs[1], 4);
    memcpy(vendor + 4, &regs[3], 4);
    memcpy(vendor + 8, &regs[2], 4);
    vendor[12] = 0;
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] >= 0x80000004) {
        for (i = 0; i < 3; ++i) {
            __cpuid(regs, (int)(0x80000002 + i));
            memcpy(p, regs, 16);
            p += 16;
        }
        *p = 0;
    }
    sp_reg_get_str(CPU_ROOT "\\0", "ProcessorNameString", cur, sizeof cur);
    sp_reg_get_str(CPU_ROOT "\\0", "Identifier", ident, sizeof ident);
    sp_log(SP_LOG_WARN,
           "residual: CPUID vendor=\"%s\" brand=\"%s\" registry name=\"%s\" "
           "identifier=\"%s\"",
           vendor, brand, cur, ident);
    return 1;
}

/* Read the CPUID brand string (48 bytes, space-padded).  Returns 0 when the
 * processor does not expose the extended brand leaves. */
static int cpuid_brand(char* out, size_t cap) {
    int regs[4];
    char* p = out;
    unsigned i;

    if (cap < 49) return 0;
    __cpuid(regs, 0x80000000);
    if ((unsigned)regs[0] < 0x80000004) { out[0] = 0; return 0; }
    for (i = 0; i < 3; ++i) {
        __cpuid(regs, (int)(0x80000002 + i));
        memcpy(p, regs, 16);
        p += 16;
    }
    *p = 0;
    return 1;
}

/* Compare the cached ProcessorNameString with the CPUID brand string.  A
 * mismatch means WMI reports one CPU while CPUID reports another. */
int sp_cpu_registry_matches_cpuid(void) {
    char brand[64];
    char cur[256] = "";
    size_t n;

    if (!cpuid_brand(brand, sizeof brand)) return -1;
    if (!sp_reg_get_str(CPU_ROOT "\\0", "ProcessorNameString", cur, sizeof cur))
        return -1;
    n = strlen(brand);
    while (n && brand[n - 1] == ' ') brand[--n] = 0;
    n = strlen(cur);
    while (n && cur[n - 1] == ' ') cur[--n] = 0;
    return _stricmp(brand, cur) == 0 ? 1 : 0;
}

/* Compare the cached Control\SystemInformation strings with the raw firmware
 * identity.  The apply path writes the same strings into both the mssmbios
 * cache and this key; when the journal is gone but the key was rewritten, this
 * is the only place the mismatch shows up. */
int sp_sysinfo_mismatch_report(void) {
    SP_FW_ID id;
    struct { const char* name; const char* val; } m[4];
    unsigned i, bad = 0;

    if (!sp_smbios_read_fw_id(&id)) return -1;
    m[0].name = "BIOSVersion";        m[0].val = id.bios_version;
    m[1].name = "BIOSReleaseDate";    m[1].val = id.bios_date;
    m[2].name = "SystemManufacturer"; m[2].val = id.sys_manufacturer;
    m[3].name = "SystemProductName";  m[3].val = id.sys_product;
    for (i = 0; i < sizeof m / sizeof m[0]; ++i) {
        char live[256] = "";
        if (!m[i].val[0]) continue;
        if (!sp_reg_get_str(SYSINFO_KEY, m[i].name, live, sizeof live))
            continue;
        if (strcmp(live, m[i].val) != 0) {
            sp_log(SP_LOG_WARN,
                   "consistency: SystemInformation %s=\"%s\" != firmware \"%s\"",
                   m[i].name, live, m[i].val);
            ++bad;
        }
    }
    return (int)bad;
}

/* Rewrite ProcessorNameString in every CPU subkey from the CPUID brand, so WMI
 * and CPUID agree again.  No journal: CPUID is the hardware truth. */
int sp_cpu_heal(SP_CTX* c) {
    char brand[64];
    char trimmed[64];
    char** subs = NULL;
    unsigned n = 0, i, changed = 0;
    size_t l;

    if (!cpuid_brand(brand, sizeof brand)) {
        sp_log(SP_LOG_WARN, "heal: CPUID brand string unavailable");
        return 1;
    }
    strcpy_s(trimmed, sizeof trimmed, brand);
    l = strlen(trimmed);
    while (l && trimmed[l - 1] == ' ') trimmed[--l] = 0;
    if (!sp_reg_enum_subkeys(CPU_ROOT, &subs, &n) || !n) {
        sp_reg_free_list(subs, n);
        sp_log(SP_LOG_WARN, "heal: no CPU registry subkeys");
        return 1;
    }
    for (i = 0; i < n; ++i) {
        char path[512];
        char cur[256] = "";
        size_t cl;
        _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", CPU_ROOT, subs[i]);
        if (!sp_reg_get_str(path, "ProcessorNameString", cur, sizeof cur) ||
            !cur[0])
            continue;
        cl = strlen(cur);
        while (cl && cur[cl - 1] == ' ') cur[--cl] = 0;
        if (_stricmp(cur, trimmed) == 0) continue;
        if (c->dry_run) {
            sp_log(SP_LOG_INFO, "heal: CPU\\%s \"%s\" -> \"%s\"", subs[i], cur,
                   trimmed);
            continue;
        }
        if (sp_reg_set_str(path, "ProcessorNameString", brand)) {
            sp_log(SP_LOG_OK, "heal: CPU\\%s ProcessorNameString -> \"%s\"",
                   subs[i], trimmed);
            ++changed;
        } else {
            sp_log(SP_LOG_WARN, "heal: CPU\\%s write failed (%lu)", subs[i],
                   GetLastError());
        }
    }
    sp_reg_free_list(subs, n);
    sp_log(SP_LOG_OK, "heal: CPU name %s (%u subkey(s))",
           c->dry_run ? "plan" : "rebuilt from CPUID", changed);
    return 1;
}

/* Rebuild the cached BIOS strings in Control\SystemInformation from the raw
 * firmware table and drop the spoofed ComputerHardwareId(s) so Windows
 * recomputes them from the hardware. */
int sp_extra_heal(SP_CTX* c) {
    SP_FW_ID id;
    struct { const char* name; const char* val; } m[4];
    unsigned i, done = 0;
    int ok = 1;

    if (!sp_smbios_read_fw_id(&id)) {
        sp_log(SP_LOG_WARN,
               "heal: raw firmware identity unreadable - SystemInformation "
               "strings left as-is");
    } else {
        m[0].name = "BIOSVersion";        m[0].val = id.bios_version;
        m[1].name = "BIOSReleaseDate";    m[1].val = id.bios_date;
        m[2].name = "SystemManufacturer"; m[2].val = id.sys_manufacturer;
        m[3].name = "SystemProductName";  m[3].val = id.sys_product;
        for (i = 0; i < sizeof m / sizeof m[0]; ++i) {
            char live[256] = "";
            if (!m[i].val[0]) continue;
            if (!sp_reg_get_str(SYSINFO_KEY, m[i].name, live, sizeof live))
                continue;
            if (strcmp(live, m[i].val) == 0) continue;
            if (c->dry_run) {
                sp_log(SP_LOG_INFO, "heal: SystemInformation %s \"%s\" -> \"%s\"",
                       m[i].name, live, m[i].val);
                ++done;
                continue;
            }
            if (sp_reg_set_str(SYSINFO_KEY, m[i].name, m[i].val)) {
                sp_log(SP_LOG_OK, "heal: SystemInformation %s -> \"%s\"",
                       m[i].name, m[i].val);
                ++done;
            } else {
                sp_log(SP_LOG_WARN, "heal: SystemInformation %s write failed",
                       m[i].name);
            }
        }
    }

    if (c->dry_run) {
        sp_log(SP_LOG_INFO,
               "heal: would delete SystemInformation ComputerHardwareId(s) so "
               "Windows recomputes them");
    } else {
        int a = sp_reg_del(SYSINFO_KEY, "ComputerHardwareId");
        int b = sp_reg_del(SYSINFO_KEY, "ComputerHardwareIds");
        if (a && b)
            sp_log(SP_LOG_OK,
                   "heal: ComputerHardwareId(s) dropped (recomputed on next "
                   "identity refresh)");
        else if (!a || !b)
            sp_log(SP_LOG_WARN, "heal: could not drop ComputerHardwareId(s)");
    }

    if (!sp_cpu_heal(c)) ok = 0;
    sp_log(SP_LOG_OK, "heal: SystemInformation %s (%u string(s))",
           c->dry_run ? "plan" : "rebuilt from firmware", done);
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
               "extra: SystemInformation BIOS strings + ComputerHardwareId(s) "
               "where present");
        sp_log(SP_LOG_INFO,
               "extra: HardwareConfig Current/profile identity + ComputerIds "
               "where present");
        if (c->stealth)
            sp_log(SP_LOG_INFO,
                   "extra: stealth - ProcessorNameString mirror skipped "
                   "(it would disagree with CPUID)");
        else
            (void)apply_cpu_mirror(NULL, 1);
        return 1;
    }

    j = sp_journal_begin(JV_EXTRA);
    if (!j) return 0;

    {
        char guid[40];
        sp_id_reset("HwProfileGuid");
        sp_guid(guid);
        if (jstr(j, IDCFG_KEY, "HwProfileGuid", guid)) {
            sp_log(SP_LOG_OK, "extra: HwProfileGuid -> %s", guid);
            ++done;
        }
    }
    {
        char guid[40];
        sp_id_reset("BuildGUID");
        sp_guid(guid);
        if (jstr(j, CV_KEY, "BuildGUID", guid)) {
            sp_log(SP_LOG_OK, "extra: BuildGUID -> %s", guid);
            ++done;
        }
    }
    {
        char guid[40];
        sp_id_reset("SusClientId");
        sp_guid(guid);
        if (jstr(j, WU_KEY, "SusClientId", guid)) {
            sp_log(SP_LOG_OK, "extra: SusClientId -> %s", guid);
            ++done;
        }
    }
    {
        unsigned char buf[64];
        sp_id_reset("SusClientIdValidation");
        sp_id_bytes(buf, sizeof buf);
        if (jbin(j, WU_KEY, "SusClientIdValidation", buf, sizeof buf)) {
            sp_log(SP_LOG_OK, "extra: SusClientIdValidation rotated");
            ++done;
        }
    }
    {
        char id[40];
        sp_id_reset("InstallationID");
        _snprintf_s(id, sizeof id, _TRUNCATE, "%08X-%04X-%04X-%04X-%012X",
                    sp_id32(), sp_id32() & 0xFFFF, sp_id32() & 0xFFFF,
                    sp_id32() & 0xFFFF, sp_id32());
        if (jstr(j, CV_KEY, "InstallationID", id)) {
            sp_log(SP_LOG_OK, "extra: InstallationID -> %s", id);
            ++done;
        }
    }

    /* Control\SystemInformation: the BIOS strings Windows keeps for telemetry
     * and the ComputerHardwareId(s) several SDKs hash as a device id.  Read the
     * identity from the mssmbios cache so this view matches the firmware
     * vector instead of reintroducing the real strings. */
    {
        SP_FW_ID fw;
        if (sp_smbios_read_id(&fw)) {
            struct { const char* name; const char* val; } map[] = {
                { "BIOSVersion",        fw.bios_version },
                { "BIOSReleaseDate",    fw.bios_date },
                { "SystemManufacturer", fw.sys_manufacturer },
                { "SystemProductName",  fw.sys_product }
            };
            unsigned k;
            for (k = 0; k < sizeof map / sizeof map[0]; ++k) {
                int r;
                if (!map[k].val[0]) continue;
                r = jstr_diff(j, SYSINFO_KEY, map[k].name, map[k].val);
                if (r > 0) {
                    sp_log(SP_LOG_OK, "extra: SystemInformation\\%s -> \"%s\"",
                           map[k].name, map[k].val);
                    ++done;
                } else if (r < 0) {
                    sp_log(SP_LOG_WARN,
                           "extra: SystemInformation\\%s write failed",
                           map[k].name);
                }
            }
        } else {
            sp_log(SP_LOG_WARN,
                   "extra: SystemInformation skipped (SMBIOS unreadable)");
        }
    }
    {
        char ids[10][42];
        const char* list[10];
        unsigned k;
        sp_id_reset("ComputerHardwareIds");
        for (k = 0; k < 10; ++k) {
            guid_braced(ids[k]);
            list[k] = ids[k];
        }
        if (jstr_diff(j, SYSINFO_KEY, "ComputerHardwareId", ids[0]) > 0) {
            sp_log(SP_LOG_OK, "extra: ComputerHardwareId -> %s", ids[0]);
            ++done;
        }
        if (jmulti(j, SYSINFO_KEY, "ComputerHardwareIds", list, 10)) {
            sp_log(SP_LOG_OK, "extra: ComputerHardwareIds -> 10 new GUIDs");
            ++done;
        }
    }

    /* HardwareConfig: the persistent boot-time copy of the SMBIOS identity,
     * including the original SystemBiosVersion and the ComputerIds strings.
     * Patch the current profile and every stored profile key. */
    {
        char** names = NULL;
        unsigned n = 0, k;
        int r = patch_hwcfg_key(j, HWCFG_CUR, &done);
        if (r < 0)
            sp_log(SP_LOG_WARN, "extra: HardwareConfig\\Current patch incomplete");
        if (sp_reg_enum_subkeys(HWCFG_ROOT, &names, &n)) {
            for (k = 0; k < n; ++k) {
                char path[MAX_PATH * 2];
                if (names[k][0] != '{') continue;
                _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", HWCFG_ROOT,
                            names[k]);
                r = patch_hwcfg_key(j, path, &done);
                if (r < 0)
                    sp_log(SP_LOG_WARN,
                           "extra: HardwareConfig\\%s patch incomplete",
                           names[k]);
            }
            sp_reg_free_list(names, n);
        }
    }

    /* CPU registry mirror.  CPUID is untouched; this only changes the name WMI
     * and the registry expose.  It is skipped in the stealth profile because a
     * different ProcessorNameString is a CPUID-vs-registry tamper signal. */
    if (c->stealth) {
        sp_log(SP_LOG_INFO,
               "extra: stealth - ProcessorNameString mirror skipped "
               "(it would disagree with CPUID)");
    } else {
        done += apply_cpu_mirror(j, 0);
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
