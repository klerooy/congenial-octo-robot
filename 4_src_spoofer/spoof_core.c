/* spoof_core.c - primitives, registry, journals, setupapi and the channel. */
#define _CRT_SECURE_NO_WARNINGS
#define INITGUID          /* define DEVPKEY_* and GUID_DEVCLASS_* here */
#include "spoof.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <bcrypt.h>
#include <setupapi.h>
#include <devguid.h>
#include <devpkey.h>
#include <cfgmgr32.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "advapi32.lib")

/* ----------------------------------------------------------------------- */
/* logging                                                                 */
/* ----------------------------------------------------------------------- */
static sp_log_fn g_log;
static void*     g_log_ctx;
static int       g_quiet;

void sp_set_log(sp_log_fn fn, void* ctx) { g_log = fn; g_log_ctx = ctx; }
/* Quiet keeps warnings, errors and the final verdict: an INFO/OK/Debug line
 * during an unattended logon pass is noise, but a refusal must never vanish. */
void sp_log_quiet(int on) { g_quiet = on; }

void sp_log(int level, const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    if (g_quiet && (level == SP_LOG_INFO || level == SP_LOG_DEBUG)) return;
    va_start(ap, fmt);
    _vsnprintf_s(buf, sizeof buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (g_log) {
        g_log(g_log_ctx, level, buf);
    } else {
        const char* tag = level == SP_LOG_ERR ? "ERR " :
                          level == SP_LOG_WARN ? "WARN" :
                          level == SP_LOG_OK ? "OK  " :
                          level == SP_LOG_DEBUG ? "DBG " : "    ";
        fprintf(stdout, "%s %s\n", tag, buf);
        fflush(stdout);
    }
}

const char* sp_vec_name(unsigned bit) {
    switch (bit) {
    case VEC_DISK:     return "disk";
    case VEC_FIRMWARE: return "firmware";
    case VEC_BIOSREG:  return "bios-registry";
    case VEC_NIC:      return "nic";
    case VEC_GPU:      return "gpu";
    case VEC_MONITOR:  return "monitor";
    case VEC_WINID:    return "winid";
    case VEC_VOLUME:   return "volume";
    case VEC_TPM:      return "tpm";
    case VEC_EXTRA:    return "extra";
    case VEC_TRACES:   return "traces";
    case VEC_HOSTNAME: return "hostname";
    case VEC_MACHINE_SID: return "machine-sid";
    default:           return "?";
    }
}

/* ----------------------------------------------------------------------- */
/* primitives                                                              */
/* ----------------------------------------------------------------------- */
int sp_is_admin(void) {
    BOOL admin = FALSE;
    PSID group = NULL;
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &group)) {
        CheckTokenMembership(NULL, group, &admin);
        FreeSid(group);
    }
    return admin != FALSE;
}

void sp_random(void* buf, size_t n) {
    if (BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)n,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        return;
    /* Rare fallback: the process is still usable, just less random. */
    {
        uint64_t x = GetTickCount64() ^ (uintptr_t)buf ^ (uintptr_t)&n;
        unsigned char* p = (unsigned char*)buf;
        size_t i;
        for (i = 0; i < n; ++i) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            p[i] = (unsigned char)x;
        }
    }
}

uint32_t sp_rand32(void) {
    uint32_t v = 0;
    sp_random(&v, sizeof v);
    return v;
}

void sp_guid(char out[40]) {
    unsigned char b[16];
    sp_random(b, sizeof b);
    b[6] = (unsigned char)((b[6] & 0x0F) | 0x40);   /* version 4 */
    b[8] = (unsigned char)((b[8] & 0x3F) | 0x80);   /* RFC 4122 variant */
    sprintf_s(out, 40, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
              b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

void sp_mac(char out[13]) {
    unsigned char b[6];
    sp_random(b, sizeof b);
    b[0] = (unsigned char)((b[0] & 0xFC) | 0x02);   /* locally administered, unicast */
    sprintf_s(out, 13, "%02X%02X%02X%02X%02X%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
}

void sp_hex(const unsigned char* in, size_t n, char* out) {
    static const char* h = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; ++i) {
        out[i * 2] = h[in[i] >> 4];
        out[i * 2 + 1] = h[in[i] & 15];
    }
    out[n * 2] = 0;
}

int sp_parse_hex(const char* in, unsigned char* out, size_t cap) {
    size_t n = 0;
    while (in[0] && in[1]) {
        int hi, lo;
        char a = in[0], b = in[1];
        hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 :
             (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
        lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 :
             (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0 || n >= cap) return -1;
        out[n++] = (unsigned char)((hi << 4) | lo);
        in += 2;
    }
    return (int)n;
}

int sp_mkdir(const char* path) {
    if (CreateDirectoryA(path, NULL)) return 1;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

int sp_exists(const char* path) {
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES;
}

char* sp_progdata_path(const char* name) {
    char dir[MAX_PATH], out[MAX_PATH * 2];
    const char* pd = getenv("ProgramData");
    if (!pd || !pd[0]) pd = "C:\\ProgramData";
    _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\RRSpoof", pd);
    CreateDirectoryA(dir, NULL);
    _snprintf_s(out, sizeof out, _TRUNCATE, "%s\\%s", dir, name);
    return _strdup(out);
}

void sp_sleep_ms(unsigned ms) { Sleep(ms); }

int sp_file_write(const char* path, const void* data, size_t n) {
    char tmp[MAX_PATH * 2];
    HANDLE h;
    DWORD put = 0;
    _snprintf_s(tmp, sizeof tmp, _TRUNCATE, "%s.tmp", path);
    h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, data, (DWORD)n, &put, NULL) || put != n) {
        CloseHandle(h);
        DeleteFileA(tmp);
        return 0;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileA(tmp);
        return 0;
    }
    return 1;
}

int sp_file_read(const char* path, void** out, size_t* n) {
    HANDLE h;
    LARGE_INTEGER size;
    void* buf;
    DWORD got = 0;
    *out = NULL; *n = 0;
    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 || size.QuadPart > (64 << 20)) {
        CloseHandle(h);
        return 0;
    }
    buf = malloc((size_t)size.QuadPart ? (size_t)size.QuadPart : 1);
    if (!buf) { CloseHandle(h); return 0; }
    if (!ReadFile(h, buf, (DWORD)size.QuadPart, &got, NULL) || got != size.QuadPart) {
        free(buf); CloseHandle(h); return 0;
    }
    CloseHandle(h);
    *out = buf; *n = got;
    return 1;
}

void sp_rand_alnum(char* out, size_t cap, size_t n) {
    static const char cs[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    size_t i;
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; ++i) out[i] = cs[sp_rand32() % (sizeof cs - 1)];
    out[n] = 0;
}

void sp_mutate_serial(const char* src, char* out, size_t cap) {
    static const char up[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const char lo[] = "abcdefghjkmnpqrstuvwxyz";
    static const char dg[] = "0123456789";
    size_t n = strlen(src), i;
    int spaced = strchr(src, ' ') != NULL;
    if (n >= cap) n = cap - 1;
    if (spaced) {
        /* A placeholder ("To be filled by O.E.M.") has no serial structure:
         * a compact token of the same length reads like a real serial. */
        for (i = 0; i < n; ++i)
            out[i] = up[sp_rand32() % (sizeof up - 1)];
        out[n] = 0;
        return;
    }
    for (i = 0; i < n; ++i) {
        unsigned char ch = (unsigned char)src[i];
        if (ch >= 'A' && ch <= 'Z') out[i] = up[sp_rand32() % (sizeof up - 1)];
        else if (ch >= 'a' && ch <= 'z') out[i] = lo[sp_rand32() % (sizeof lo - 1)];
        else if (ch >= '0' && ch <= '9') out[i] = dg[sp_rand32() % (sizeof dg - 1)];
        else out[i] = (char)ch;
    }
    out[n] = 0;
}

/* Change digits, keep the brand letters, so a model string still looks like a
 * member of the same family.  If there is no digit, touch the second half. */
void sp_mutate_model(const char* src, char* out, size_t cap) {
    static const char dg[] = "0123456789";
    static const char up[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    size_t n = strlen(src), i;
    int touched = 0;
    if (n >= cap) n = cap - 1;
    memcpy(out, src, n);
    out[n] = 0;
    for (i = 0; i < n; ++i) {
        if (src[i] >= '0' && src[i] <= '9') {
            out[i] = dg[sp_rand32() % (sizeof dg - 1)];
            touched = 1;
        }
    }
    if (!touched && n > 2) {
        for (i = n / 2; i < n; ++i) {
            if (src[i] >= 'A' && src[i] <= 'Z')
                out[i] = up[sp_rand32() % (sizeof up - 1)];
            else if (src[i] >= 'a' && src[i] <= 'z')
                out[i] = (char)(up[sp_rand32() % (sizeof up - 1)] + 32);
        }
    }
}

/* Keep a date a date: same MM/DD/YYYY shape, valid fields. */
void sp_mutate_date(const char* src, char* out, size_t cap) {
    unsigned mo = 1 + sp_rand32() % 12;
    unsigned da = 1 + sp_rand32() % 28;
    unsigned yr = 2019 + sp_rand32() % 6;
    if (strlen(src) == 10 && src[2] == '/' && src[5] == '/') {
        sprintf_s(out, cap, "%02u/%02u/%04u", mo, da, yr);
        return;
    }
    sp_mutate_serial(src, out, cap);
}

void sp_fit_model(const char* src, int gpu, char* out, size_t cap) {
    static const char* gpus[] = {
        "NVIDIA GeForce RTX 4070", "NVIDIA GeForce RTX 4080 SUPER",
        "NVIDIA GeForce RTX 3080 Ti", "AMD Radeon RX 7800 XT",
        "AMD Radeon RX 6700 XT", "Intel Arc A770 Graphics",
        "NVIDIA RTX A4000", "AMD Radeon Pro W6800"
    };
    static const char* disks[] = {
        "Samsung SSD 990 PRO 2TB", "Samsung SSD 980 PRO 1TB",
        "WD_BLACK SN850X 2TB", "Crucial P5 Plus 1TB",
        "Kingston KC3000 2TB", "Seagate FireCuda 530 1TB",
        "SK hynix Platinum P41 2TB", "Micron 3400 NVMe 1TB"
    };
    const char* pick;
    size_t slen = strlen(src), plen, i;
    if (slen == 0 || cap == 0) { if (cap) out[0] = 0; return; }
    if (slen >= cap) slen = cap - 1;
    pick = gpu ? gpus[sp_rand32() % (sizeof gpus / sizeof gpus[0])]
               : disks[sp_rand32() % (sizeof disks / sizeof disks[0])];
    plen = strlen(pick);
    for (i = 0; i < slen; ++i) out[i] = i < plen ? pick[i] : ' ';
    out[slen] = 0;
}

/* ----------------------------------------------------------------------- */
/* registry                                                                */
/* ----------------------------------------------------------------------- */
int sp_reg_get(const char* path, const char* name, DWORD* type,
               unsigned char** data, DWORD* len) {
    HKEY k;
    DWORD t = 0, n = 0, got = 0;
    unsigned char* buf;
    LONG r;
    *data = NULL; *len = 0;
    if (type) *type = 0;
    r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k);
    if (r != ERROR_SUCCESS) return 0;
    r = RegQueryValueExA(k, name, NULL, &t, NULL, &n);
    if (r != ERROR_SUCCESS) { RegCloseKey(k); return 0; }
    buf = (unsigned char*)malloc(n ? n : 1);
    if (!buf) { RegCloseKey(k); return 0; }
    r = RegQueryValueExA(k, name, NULL, &t, buf, &n);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS) { free(buf); return 0; }
    *data = buf; *len = n;
    if (type) *type = t;
    return 1;
}

int sp_reg_get_str(const char* path, const char* name, char* out, DWORD cap) {
    DWORD t = 0, n = 0;
    unsigned char* d = NULL;
    int ok;
    if (!sp_reg_get(path, name, &t, &d, &n)) return 0;
    ok = (t == REG_SZ || t == REG_EXPAND_SZ || t == REG_MULTI_SZ);
    if (ok && n && cap) {
        DWORD c = n < cap - 1 ? n : cap - 1;
        memcpy(out, d, c);
        out[c] = 0;
    }
    free(d);
    return ok;
}

int sp_reg_set(const char* path, const char* name, DWORD type,
               const void* data, DWORD len) {
    HKEY k;
    LONG r;
    r = RegCreateKeyExA(HKEY_LOCAL_MACHINE, path, 0, NULL, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &k, NULL);
    if (r != ERROR_SUCCESS) return 0;
    r = RegSetValueExA(k, name, 0, type, (const BYTE*)data, len);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

int sp_reg_set_str(const char* path, const char* name, const char* value) {
    return sp_reg_set(path, name, REG_SZ, value, (DWORD)strlen(value) + 1);
}

int sp_reg_get_dword(const char* path, const char* name, DWORD* out) {
    DWORD t = 0, n = 0;
    unsigned char* d = NULL;
    int ok;
    if (!sp_reg_get(path, name, &t, &d, &n)) return 0;
    ok = t == REG_DWORD && n == 4;
    if (ok && out) *out = *(DWORD*)d;
    free(d);
    return ok;
}

int sp_reg_get_qword(const char* path, const char* name, uint64_t* out) {
    DWORD t = 0, n = 0;
    unsigned char* d = NULL;
    int ok;
    if (!sp_reg_get(path, name, &t, &d, &n)) return 0;
    ok = t == REG_QWORD && n == 8;
    if (ok && out) *out = *(uint64_t*)d;
    free(d);
    return ok;
}

int sp_reg_set_dword(const char* path, const char* name, DWORD value) {
    return sp_reg_set(path, name, REG_DWORD, &value, 4);
}

int sp_reg_set_qword(const char* path, const char* name, uint64_t value) {
    return sp_reg_set(path, name, REG_QWORD, &value, 8);
}

int sp_reg_del(const char* path, const char* name) {
    HKEY k;
    LONG r;
    r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                      KEY_SET_VALUE | KEY_WOW64_64KEY, &k);
    if (r != ERROR_SUCCESS) return 0;
    r = RegDeleteValueA(k, name);
    RegCloseKey(k);
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
}

int sp_reg_key_exists(const char* path) {
    HKEY k;
    LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                           KEY_READ | KEY_WOW64_64KEY, &k);
    if (r == ERROR_SUCCESS) { RegCloseKey(k); return 1; }
    return 0;
}

int sp_reg_enum_subkeys(const char* path, char*** names, unsigned* count) {
    HKEY k;
    DWORD i, n = 0;
    char name[256];
    char** list = NULL;
    unsigned used = 0;
    *names = NULL; *count = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0,
                      KEY_READ | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY,
                      &k) != ERROR_SUCCESS)
        return 0;
    if (RegQueryInfoKeyA(k, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL,
                         NULL, NULL, NULL) != ERROR_SUCCESS) {
        RegCloseKey(k);
        return 0;
    }
    if (n) list = (char**)calloc(n, sizeof(char*));
    for (i = 0; i < n && list; ++i) {
        DWORD c = sizeof name;
        if (RegEnumKeyExA(k, i, name, &c, NULL, NULL, NULL, NULL) == ERROR_SUCCESS)
            list[used++] = _strdup(name);
    }
    RegCloseKey(k);
    *names = list; *count = used;
    return used > 0;
}

void sp_reg_free_list(char** names, unsigned count) {
    unsigned i;
    if (!names) return;
    for (i = 0; i < count; ++i) free(names[i]);
    free(names);
}

/* ----------------------------------------------------------------------- */
/* journal                                                                 */
/* ----------------------------------------------------------------------- */
#define SP_J_MAGIC 0x3152524Au     /* 'JRR1' */
#define SP_J_VER   1u
#define SP_J_ABSENT 0x80000000u

typedef struct {
    unsigned kind;
    DWORD type;
    unsigned flags;
    char* name;
    unsigned char* oldv;
    DWORD oldlen;
    unsigned char* newv;
    DWORD newlen;
} J_REC;

struct sp_journal {
    unsigned vector;
    J_REC* rec;
    unsigned count, cap;
    unsigned char* file;
    size_t filelen;
    unsigned cursor;
    int open_for_read;
};

typedef struct {
    uint32_t magic, version, vector, count;
    uint64_t stamp;
    uint32_t crc, reserved;
} J_HEAD;

typedef struct {
    uint32_t kind, type, flags, name_len, old_len, new_len;
} J_RHDR;

static uint32_t fnv32(const void* p, size_t n) {
    const unsigned char* b = (const unsigned char*)p;
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < n; ++i) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static char* j_path(unsigned vector) {
    char name[32];
    _snprintf_s(name, sizeof name, _TRUNCATE, "vec_%02u.dat", vector);
    return sp_progdata_path(name);
}

static int j_add(sp_journal* j, unsigned kind, DWORD type, unsigned flags,
                 const char* name, const void* oldv, DWORD oldlen,
                 const void* newv, DWORD newlen) {
    J_REC* r;
    if (j->count == j->cap) {
        unsigned cap = j->cap ? j->cap * 2 : 8;
        J_REC* nr = (J_REC*)realloc(j->rec, cap * sizeof(J_REC));
        if (!nr) return 0;
        j->rec = nr; j->cap = cap;
    }
    r = &j->rec[j->count];
    memset(r, 0, sizeof *r);
    r->kind = kind;
    r->type = type;
    r->flags = flags;
    r->name = _strdup(name);
    if (oldlen) {
        r->oldv = (unsigned char*)malloc(oldlen);
        if (r->oldv) memcpy(r->oldv, oldv, oldlen);
        else { free(r->name); return 0; }
    }
    r->oldlen = oldlen;
    if (newlen) {
        r->newv = (unsigned char*)malloc(newlen);
        if (r->newv) memcpy(r->newv, newv, newlen);
        else { free(r->name); free(r->oldv); return 0; }
    }
    r->newlen = newlen;
    ++j->count;
    return 1;
}

sp_journal* sp_journal_begin(unsigned vector) {
    sp_journal* j = (sp_journal*)calloc(1, sizeof *j);
    if (!j) return NULL;
    j->vector = vector;
    return j;
}

/* Journal record names are "path\x01value".  0x01 cannot occur in a registry
 * key path or value name, and unlike an embedded NUL it survives _strdup and
 * the on-disk round trip. */
int sp_journal_reg(sp_journal* j, const char* path, const char* name,
                   DWORD type, const void* oldv, DWORD oldlen, int old_absent,
                   const void* newv, DWORD newlen) {
    char full[1024];
    size_t pl = strlen(path), nl = strlen(name);
    if (pl + 1 + nl + 1 > sizeof full) return 0;
    memcpy(full, path, pl);
    full[pl] = '\x01';
    memcpy(full + pl + 1, name, nl + 1);
    return j_add(j, SP_JK_REG, type, old_absent ? SP_J_ABSENT : 0, full,
                 oldv, oldlen, newv, newlen);
}

int sp_journal_parts(char* full, char** path, char** value) {
    char* sep = strchr(full, '\x01');
    if (!sep) return 0;
    *sep = 0;
    *path = full;
    *value = sep + 1;
    return 1;
}

int sp_journal_blob(sp_journal* j, const char* tag,
                    const void* oldv, DWORD oldlen,
                    const void* newv, DWORD newlen) {
    return j_add(j, SP_JK_BLOB, 0, 0, tag, oldv, oldlen, newv, newlen);
}

int sp_journal_commit(sp_journal* j) {
    size_t need = sizeof(J_HEAD);
    unsigned i;
    unsigned char* buf;
    J_HEAD* h;
    unsigned char* p;
    char* path;
    int ok;
    if (!j || !j->count) return 0;
    for (i = 0; i < j->count; ++i) {
        need += sizeof(J_RHDR) + strlen(j->rec[i].name) + 1 +
                j->rec[i].oldlen + j->rec[i].newlen;
    }
    buf = (unsigned char*)calloc(1, need);
    if (!buf) return 0;
    h = (J_HEAD*)buf;
    h->magic = SP_J_MAGIC;
    h->version = SP_J_VER;
    h->vector = j->vector;
    h->count = j->count;
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        h->stamp = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    }
    p = buf + sizeof(J_HEAD);
    for (i = 0; i < j->count; ++i) {
        J_REC* r = &j->rec[i];
        J_RHDR* rh = (J_RHDR*)p;
        size_t nl = strlen(r->name) + 1;
        rh->kind = r->kind;
        rh->type = r->type;
        rh->flags = r->flags;
        rh->name_len = (uint32_t)nl;
        rh->old_len = r->oldlen;
        rh->new_len = r->newlen;
        memcpy(p + sizeof(J_RHDR), r->name, nl);
        if (r->oldlen) memcpy(p + sizeof(J_RHDR) + nl, r->oldv, r->oldlen);
        if (r->newlen) memcpy(p + sizeof(J_RHDR) + nl + r->oldlen, r->newv, r->newlen);
        p += sizeof(J_RHDR) + nl + r->oldlen + r->newlen;
    }
    h->crc = fnv32(buf + sizeof(J_HEAD), need - sizeof(J_HEAD));
    path = j_path(j->vector);
    ok = sp_file_write(path, buf, need);
    free(path);
    free(buf);
    return ok;
}

void sp_journal_abort(sp_journal* j) {
    unsigned i;
    if (!j) return;
    for (i = 0; i < j->count; ++i) {
        free(j->rec[i].name);
        free(j->rec[i].oldv);
        free(j->rec[i].newv);
    }
    free(j->rec);
    free(j);
}

static void j_free_records(sp_journal* j) {
    unsigned i;
    for (i = 0; i < j->count; ++i) {
        free(j->rec[i].name);
        free(j->rec[i].oldv);
        free(j->rec[i].newv);
    }
    free(j->rec);
    j->rec = NULL; j->count = j->cap = 0;
}

sp_journal* sp_journal_open(unsigned vector) {
    sp_journal* j = (sp_journal*)calloc(1, sizeof *j);
    char* path;
    unsigned char* buf = NULL;
    size_t n = 0, off;
    J_HEAD* h;
    unsigned i;
    if (!j) return NULL;
    j->vector = vector;
    path = j_path(vector);
    if (!sp_file_read(path, (void**)&buf, &n) || n < sizeof(J_HEAD)) {
        free(path); free(j); return NULL;
    }
    free(path);
    h = (J_HEAD*)buf;
    if (h->magic != SP_J_MAGIC || h->version != SP_J_VER ||
        h->crc != fnv32(buf + sizeof(J_HEAD), n - sizeof(J_HEAD)) ||
        h->count > 4096) {
        free(buf); free(j); return NULL;
    }
    off = sizeof(J_HEAD);
    for (i = 0; i < h->count; ++i) {
        J_RHDR* rh;
        size_t nl;
        if (off + sizeof(J_RHDR) > n) goto bad;
        rh = (J_RHDR*)(buf + off);
        nl = rh->name_len;
        if (!nl || nl > 4096 || off + sizeof(J_RHDR) + nl + rh->old_len + rh->new_len > n)
            goto bad;
        if (!j_add(j, rh->kind, rh->type, rh->flags,
                   (const char*)(buf + off + sizeof(J_RHDR)),
                   rh->old_len ? buf + off + sizeof(J_RHDR) + nl : NULL,
                   rh->old_len,
                   rh->new_len ? buf + off + sizeof(J_RHDR) + nl + rh->old_len : NULL,
                   rh->new_len))
            goto bad;
        off += sizeof(J_RHDR) + nl + rh->old_len + rh->new_len;
    }
    j->file = buf;
    j->filelen = n;
    j->open_for_read = 1;
    j->cursor = 0;
    return j;
bad:
    j_free_records(j);
    free(buf);
    free(j);
    return NULL;
}

int sp_journal_count(sp_journal* j) { return j ? (int)j->count : 0; }

int sp_journal_next(sp_journal* j, unsigned* kind, char** name, DWORD* type,
                    unsigned char** oldv, DWORD* oldlen, int* old_absent,
                    unsigned char** newv, DWORD* newlen) {
    J_REC* r;
    if (!j || j->cursor >= j->count) return 0;
    r = &j->rec[j->cursor++];
    if (kind) *kind = r->kind;
    if (name) *name = r->name;
    if (type) *type = r->type;
    if (oldv) *oldv = r->oldv;
    if (oldlen) *oldlen = r->oldlen;
    if (old_absent) *old_absent = (r->flags & SP_J_ABSENT) != 0;
    if (newv) *newv = r->newv;
    if (newlen) *newlen = r->newlen;
    return 1;
}

void sp_journal_close(sp_journal* j) {
    if (!j) return;
    j_free_records(j);
    free(j->file);
    free(j);
}

int sp_journal_remove(unsigned vector) {
    char* p = j_path(vector);
    int ok = DeleteFileA(p) || GetLastError() == ERROR_FILE_NOT_FOUND;
    free(p);
    return ok;
}

int sp_journal_exists(unsigned vector) {
    char* p = j_path(vector);
    int ok = sp_exists(p);
    free(p);
    return ok;
}

/* Split a journal name "path\x01value" in place. */
static int j_split(char* full, char** path, char** name) {
    return sp_journal_parts(full, path, name);
}

int sp_journal_revert(unsigned vector, int force, unsigned* drift) {
    sp_journal* j = sp_journal_open(vector);
    unsigned kind, restored = 0, driftn = 0, failed = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    if (drift) *drift = 0;
    if (!j) return -1;
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        DWORD curt = 0, curlen = 0;
        unsigned char* cur = NULL;
        int has;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!j_split(full, &path, &val)) continue;
        has = sp_reg_get(path, val, &curt, &cur, &curlen);
        if (has && curlen == newlen && curt == type && memcmp(cur, newv, newlen) == 0) {
            /* currently spoofed: put the original back */
            if (absent) {
                if (!sp_reg_del(path, val)) ++failed;
            } else if (!sp_reg_set(path, val, type, oldv, oldlen)) {
                sp_log(SP_LOG_ERR, "restore %s\\%s failed", path, val);
                ++failed;
            }
            ++restored;
        } else if (!has && absent) {
            ++restored;                      /* already original */
        } else if (has && !absent && curt == type && curlen == oldlen &&
                   memcmp(cur, oldv, oldlen) == 0) {
            ++restored;                      /* already original */
        } else {
            ++driftn;
            sp_log(SP_LOG_WARN, "drift %s\\%s (value changed outside the spoofer)",
                   path, val);
            if (force) {
                /* The forced restore writes the journaled original over the
                 * drifted value, so the record is settled and must not keep
                 * blocking the next apply. */
                if (absent) {
                    if (!sp_reg_del(path, val)) ++failed;
                } else if (!sp_reg_set(path, val, type, oldv, oldlen)) {
                    ++failed;
                }
                ++restored;
            }
        }
        free(cur);
    }
    sp_journal_close(j);
    if (drift) *drift = driftn;
    /* -2 tells the caller that at least one write failed.  The journal is
     * deliberately left in place so the operator can retry. */
    if (failed) return -2;
    /* Drift without --force keeps the journal so a deliberate restore can
     * still happen; after a forced settlement there is nothing left to keep. */
    if (restored && (!driftn || force)) sp_journal_remove(vector);
    return (int)restored;
}

int sp_journal_verify(unsigned vector, unsigned* spoofed, unsigned* original,
                      unsigned* changed) {
    sp_journal* j = sp_journal_open(vector);
    unsigned kind, s = 0, o = 0, c = 0;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    if (spoofed) *spoofed = 0;
    if (original) *original = 0;
    if (changed) *changed = 0;
    if (!j) return 0;
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char full[1024];
        char *path, *val;
        DWORD curt = 0, curlen = 0;
        unsigned char* cur = NULL;
        int has;
        if (kind != SP_JK_REG) continue;
        strcpy_s(full, sizeof full, name);
        if (!j_split(full, &path, &val)) continue;
        has = sp_reg_get(path, val, &curt, &cur, &curlen);
        if (has && curt == type && curlen == newlen && memcmp(cur, newv, newlen) == 0)
            ++s;
        else if ((!has && absent) ||
                 (has && !absent && curt == type && curlen == oldlen &&
                  memcmp(cur, oldv, oldlen) == 0))
            ++o;
        else
            ++c;
        free(cur);
    }
    sp_journal_close(j);
    if (spoofed) *spoofed = s;
    if (original) *original = o;
    if (changed) *changed = c;
    return (int)(s + o + c);
}

void sp_journal_dump(unsigned vector) {
    sp_journal* j = sp_journal_open(vector);
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    if (!j) { sp_log(SP_LOG_WARN, "no journal for %s", sp_vec_name(vector)); return; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        char hx[193];
        if (kind == SP_JK_REG) {
            char full[1024];
            char *path, *val;
            strcpy_s(full, sizeof full, name);
            if (!j_split(full, &path, &val)) continue;
            sp_log(SP_LOG_INFO, "J reg %s\\%s type=%lu old=%s(%lu) new=%s(%lu)",
                   path, val, (unsigned long)type, absent ? "<absent>" : "",
                   (unsigned long)oldlen, "", (unsigned long)newlen);
            if (!absent && oldlen && oldlen <= 96) {
                sp_hex(oldv, oldlen, hx);
                sp_log(SP_LOG_DEBUG, "   old %s", hx);
            }
            if (newlen && newlen <= 96) {
                sp_hex(newv, newlen, hx);
                sp_log(SP_LOG_DEBUG, "   new %s", hx);
            }
        } else {
            sp_log(SP_LOG_INFO, "J blob %s old=%lu new=%lu", name,
                   (unsigned long)oldlen, (unsigned long)newlen);
        }
    }
    sp_journal_close(j);
}

/* ----------------------------------------------------------------------- */
/* setupapi helpers                                                        */
/* ----------------------------------------------------------------------- */
int sp_get_device_instance(const GUID* classGuid, const char* matchName,
                           const char* matchValue, char* out, DWORD cap) {
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DWORD i;
    int found = 0;
    set = SetupDiGetClassDevsA(classGuid, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    dev.cbSize = sizeof dev;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
        char inst[512];
        if (!SetupDiGetDeviceInstanceIdA(set, &dev, inst, sizeof inst, NULL)) continue;
        if (matchName && matchValue) {
            char val[512] = {0};
            if (!SetupDiGetDeviceRegistryPropertyA(set, &dev, SPDRP_DEVICEDESC,
                                                   NULL, (PBYTE)val, sizeof val, NULL))
                val[0] = 0;
            if (_stricmp(val, matchValue) != 0) {
                /* Also try the instance-id suffix as a match. */
                if (!strstr(inst, matchValue)) continue;
            }
        }
        strcpy_s(out, cap, inst);
        found = 1;
        break;
    }
    SetupDiDestroyDeviceInfoList(set);
    return found;
}

int sp_restart_device(const GUID* classGuid, const char* instanceId, int wait_ms) {
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DWORD i;
    int ok = 0;
    set = SetupDiGetClassDevsA(classGuid, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    dev.cbSize = sizeof dev;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
        char inst[512];
        SP_PROPCHANGE_PARAMS p;
        if (!SetupDiGetDeviceInstanceIdA(set, &dev, inst, sizeof inst, NULL)) continue;
        if (instanceId && _stricmp(inst, instanceId) != 0) continue;
        memset(&p, 0, sizeof p);
        p.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        p.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        p.StateChange = DICS_PROPCHANGE;
        p.Scope = DICS_FLAG_GLOBAL;
        p.HwProfile = 0;
        if (!SetupDiSetClassInstallParamsA(set, &dev, &p.ClassInstallHeader,
                                           sizeof p))
            continue;
        if (SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, &dev)) ok = 1;
    }
    SetupDiDestroyDeviceInfoList(set);
    if (wait_ms > 0) Sleep((DWORD)wait_ms);
    return ok;
}

int sp_set_device_string(const GUID* classGuid, const char* instanceId,
                         const GUID* propGuid, DWORD propId, const wchar_t* value) {
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DEVPROPKEY key;
    DWORD i;
    int ok = 0;
    set = SetupDiGetClassDevsA(classGuid, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    key.fmtid = *propGuid;
    key.pid = propId;
    dev.cbSize = sizeof dev;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
        char inst[512];
        if (!SetupDiGetDeviceInstanceIdA(set, &dev, inst, sizeof inst, NULL)) continue;
        if (instanceId && _stricmp(inst, instanceId) != 0) continue;
        if (SetupDiSetDevicePropertyW(set, &dev, &key, DEVPROP_TYPE_STRING,
                                      (BYTE*)(void*)value,
                                      (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)),
                                      0))
            ok = 1;
    }
    SetupDiDestroyDeviceInfoList(set);
    return ok;
}

int sp_restart_device_by_key(const GUID* classGuid, const char* matchValue,
                             const char* matchName, int wait_ms) {
    HDEVINFO set;
    SP_DEVINFO_DATA dev;
    DWORD i;
    int ok = 0;
    set = SetupDiGetClassDevsA(classGuid, NULL, NULL, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return 0;
    dev.cbSize = sizeof dev;
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &dev); ++i) {
        char val[512] = {0};
        SP_PROPCHANGE_PARAMS p;
        DWORD regType = 0;
        if (!SetupDiGetDeviceRegistryPropertyA(set, &dev, SPDRP_DEVICEDESC, &regType,
                                               (PBYTE)val, sizeof val, NULL))
            val[0] = 0;
        if (_stricmp(val, matchValue) != 0) continue;
        (void)matchName;
        memset(&p, 0, sizeof p);
        p.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        p.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        p.StateChange = DICS_PROPCHANGE;
        p.Scope = DICS_FLAG_GLOBAL;
        p.HwProfile = 0;
        if (SetupDiSetClassInstallParamsA(set, &dev, &p.ClassInstallHeader, sizeof p) &&
            SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, set, &dev))
            ok = 1;
    }
    SetupDiDestroyDeviceInfoList(set);
    if (wait_ms > 0) Sleep((DWORD)wait_ms);
    return ok;
}

/* Ask WMI to rebuild its cache after a registry identity change.  The mssmbios
 * service keeps the SMBIOS blob under its Data key; stopping/starting the
 * service makes WMI providers re-read it on the next query. */
int sp_refresh_wmi(void) {
    SC_HANDLE scm, svc;
    int ok = 0;
    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    svc = OpenServiceA(scm, "mssmbios", SERVICE_STOP | SERVICE_START |
                                          SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st;
        if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
            int i;
            for (i = 0; i < 50; ++i) {
                if (!QueryServiceStatus(svc, &st)) break;
                if (st.dwCurrentState == SERVICE_STOPPED) break;
                Sleep(100);
            }
        }
        if (StartServiceA(svc, 0, NULL) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
            ok = 1;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

int sp_admin_gate(const char* what) {
    if (sp_is_admin()) return 1;
    sp_log(SP_LOG_ERR, "%s needs an elevated process (run as administrator)", what);
    return 0;
}

/* ----------------------------------------------------------------------- */
/* channel client                                                          */
/* ----------------------------------------------------------------------- */
static HANDLE g_map;
static volatile unsigned char* g_view;
static uint32_t g_seq;

/* "SpfChan_9C21" XOR 0xA7.  12 bytes, no terminator stored. */
static const unsigned char g_name_enc[] = {
    'S' ^ 0xA7, 'p' ^ 0xA7, 'f' ^ 0xA7, 'C' ^ 0xA7,
    'h' ^ 0xA7, 'a' ^ 0xA7, 'n' ^ 0xA7, '_' ^ 0xA7,
    '9' ^ 0xA7, 'C' ^ 0xA7, '2' ^ 0xA7, '1' ^ 0xA7
};

static int ch_open(void) {
    char name[64] = "Local\\";
    unsigned i;
    if (g_view) return 1;
    for (i = 0; i < sizeof g_name_enc; ++i)
        name[6 + i] = (char)(g_name_enc[i] ^ 0xA7);
    name[6 + sizeof g_name_enc] = 0;
    g_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                               0, SP_CHANNEL_BYTES, name);
    if (!g_map) return 0;
    g_view = (volatile unsigned char*)MapViewOfFile(g_map, FILE_MAP_ALL_ACCESS,
                                                    0, 0, 0);
    if (!g_view) {
        CloseHandle(g_map);
        g_map = NULL;
        return 0;
    }
    return 1;
}

static int wait_reply(uint32_t seq, int timeout_ms, SP_REP* out) {
    SP_REP* r = (SP_REP*)(g_view + SP_OFF_REP);
    ULONGLONG t0 = GetTickCount64();
    for (;;) {
        if (r->magic == SP_REP_MAGIC && r->seq == seq) {
            MemoryBarrier();
            if (out) *out = *r;
            return 1;
        }
        if ((int)(GetTickCount64() - t0) > timeout_ms) return 0;
        Sleep(1);
    }
}

static int send_req(uint32_t op, uint32_t a0, uint32_t a1,
                    uint64_t a, uint64_t b, int timeout_ms, SP_REP* rep) {
    SP_REQ* q;
    uint32_t seq;
    if (!ch_open()) return 0;
    /* Seed the sequence from the process identity so two runs started in the
     * same tick cannot both send sequence 1. */
    if (!g_seq)
        g_seq = (GetCurrentProcessId() * 2654435761u) ^ (uint32_t)GetTickCount();
    q = (SP_REQ*)(g_view + SP_OFF_REQ);
    memset((void*)q, 0, sizeof *q);
    seq = ++g_seq;
    q->seq = seq;
    q->op = op;
    q->pid = GetCurrentProcessId();
    q->a0 = a0; q->a1 = a1;
    q->a = a; q->b = b;
    MemoryBarrier();
    q->magic = SP_REQ_MAGIC;
    if (!wait_reply(seq, timeout_ms, rep)) return 0;
    return 1;
}

int sp_chan_ping(int timeout_ms, SP_REP* out) {
    SP_REP rep;
    if (!send_req(SP_OP_PING, 0, 0, 0, 0, timeout_ms, &rep)) return 0;
    if (out) *out = rep;
    return rep.status >= 0;
}

/* Same round trip, but success means "something answered", not "it answered
 * yes".  A non-elevated caller gets STATUS_ACCESS_DENIED here, which is how
 * status can tell a live driver from a missing one. */
int sp_chan_probe(int timeout_ms, SP_REP* out) {
    SP_REP rep;
    if (!send_req(SP_OP_PING, 0, 0, 0, 0, timeout_ms, &rep)) return 0;
    if (out) *out = rep;
    return 1;
}

int sp_chan_smbios(const SP_SMBIOS_HDR* hdr, const SP_PATCH* patches,
                   uint32_t count, uint32_t table_len, SP_REP* rep,
                   int timeout_ms) {
    unsigned char* data;
    uint32_t bytes;
    SP_SMBIOS_HDR local;
    if (!ch_open()) return 0;
    if (count > SP_MAX_PATCHES) return 0;
    bytes = (uint32_t)sizeof(SP_SMBIOS_HDR) + count * (uint32_t)sizeof(SP_PATCH);
    if (bytes > SP_DATA_MAX) return 0;
    local = *hdr;
    local.count = count;
    local.table_len = table_len;
    data = (unsigned char*)g_view + SP_OFF_DATA;
    memcpy(data, &local, sizeof local);
    if (count) memcpy(data + sizeof local, patches, count * sizeof(SP_PATCH));
    return send_req(SP_OP_SMBIOS, count, table_len, bytes, 0,
                    timeout_ms, rep);
}

int sp_chan_disk(const SP_DISK_HDR* hdr, const SP_RULE* rules,
                 uint32_t count, int enabled, SP_REP* rep, int timeout_ms) {
    unsigned char* data;
    uint32_t bytes;
    SP_DISK_HDR local;
    if (!ch_open()) return 0;
    if (count > SP_MAX_DISKS) return 0;
    bytes = (uint32_t)sizeof(SP_DISK_HDR) + count * (uint32_t)sizeof(SP_RULE);
    if (bytes > SP_DATA_MAX) return 0;
    local = *hdr;
    local.count = count;
    local.enabled = enabled ? 1u : 0u;
    data = (unsigned char*)g_view + SP_OFF_DATA;
    memcpy(data, &local, sizeof local);
    if (count) memcpy(data + sizeof local, rules, count * sizeof(SP_RULE));
    return send_req(SP_OP_DISK, count, enabled ? 1u : 0u, bytes, 0,
                    timeout_ms, rep);
}

int sp_chan_tpm(const SP_TPM_HDR* hdr, SP_REP* rep, int timeout_ms) {
    unsigned char* data;
    SP_TPM_HDR local;
    if (!ch_open()) return 0;
    if (sizeof local > SP_DATA_MAX) return 0;
    local = *hdr;
    data = (unsigned char*)g_view + SP_OFF_DATA;
    memcpy(data, &local, sizeof local);
    return send_req(SP_OP_TPM, (uint32_t)sizeof local, hdr->enabled ? 1u : 0u,
                    sizeof local, 0, timeout_ms, rep);
}

int sp_chan_stop(void) {
    SP_REP rep;
    return send_req(SP_OP_STOP, 0, 0, 0, 0, 1000, &rep);
}

int sp_chan_stat(SP_REP* rep, int timeout_ms) {
    return send_req(SP_OP_STAT, 0, 0, 0, 0, timeout_ms, rep);
}

/* Reads the blob the driver mirrored on the last OP_STAT.  Returns its length,
 * clamped to cap; 0 means the driver has not captured a query yet. */
unsigned sp_chan_dump(unsigned char* out, unsigned cap) {
    unsigned char* src;
    unsigned n;
    if (!g_view) return 0;
    src = (unsigned char*)g_view + SP_OFF_DATA + SP_DUMP_OFF;
    n = *(unsigned*)src;
    if (n > cap) n = cap;
    memcpy(out, src + 4, n);
    return n;
}
