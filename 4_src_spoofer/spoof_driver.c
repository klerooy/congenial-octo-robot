/* spoof_driver.c - kernel-mode loader for RRSpoof.
 *
 * The kernel image (driver\spoof_drv.sys) is unsigned, so a stock boot refuses
 * to start it.  The loader borrows a genuinely signed, vulnerable driver and
 * uses it to get the image past Code Integrity for the duration of the load
 * WITHOUT ever disabling driver-signature enforcement:
 *
 *   1. stage a vulnerable vehicle under a random %TEMP% name and start it
 *      with a random service name.  signeddrv.sys (WinNotify, Microsoft
 *      WHCP-signed) is the primary vehicle: its 0x222060 IOCTL forwards into
 *      MmCopyVirtualMemory with PreviousMode=KernelMode, which is a safe
 *      arbitrary kernel read/write.  RTCore64.sys (MSI Afterburner, signed by
 *      MICRO-STAR) is the fallback with a fully inline 4-byte read/write;
 *   2. preferred path - through the vehicle's arbitrary kernel read/write
 *      primitive, point the two image-validation entries of ntoskrnl's
 *      SeCiCallbacks table (CiValidateImageHeader at +0x20, CiValidateImageData
 *      at +0x28) at a GuardCF-valid "xor eax,eax; ret" thunk inside ntoskrnl,
 *      so validation reports success while DSE itself stays enabled: no
 *      g_CiOptions write and no CodeIntegrity "unsigned image" event;
 *   3. start our image through NtLoadDriver on a directly-written service key
 *      (no SCM install, so no System event 7045), then drop its
 *      \Driver\<name> directory entry with ObMakeTemporaryObject.  The
 *      PsLoadedModuleList entry and the image are left intact on purpose:
 *      PatchGuard checks that list (0x109 parameter 4 = 0x19) and a
 *      module-list unlink reboots the machine seconds after the load;
 *   4. restore the original callback pointers and verify the read-back;
 *   5. fallback path, used only if the table layout or thunk does not match
 *      this build: zero ci!g_CiOptions, start the image, restore the stock
 *      value (the older behaviour);
 *   6. stop/delete the borrowed driver, delete its file and the service key,
 *      delete the staged copy of our image;
 *   7. wait for the user-mode channel to answer with the expected protocol.
 *
 * Nothing of the borrowed driver survives.  Our image stays resident until the
 * next boot (it cannot be unloaded after hiding), which is what the spoofer
 * wants: the disk/TPM hooks and the patched SMBIOS table must live for the
 * whole game session.
 *
 * The registry-only fallback still works if this file is not used; every vector
 * falls back to its registry path when sp_driver_ready() is false.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <psapi.h>

#define RTC_DEVICE   "\\\\.\\RTCore64"
#define RTC_READ     0x80002048u
#define RTC_WRITE    0x8000204Cu

/* signeddrv.sys (WinNotify) - Microsoft WHCP-signed.  The IOCTL 0x222060
 * handler (0x20-byte METHOD_BUFFERED request) forwards straight into
 * MmCopyVirtualMemory:
 *
 *   +0x00 ProcessId       (u32)  source process identifier
 *   +0x08 SourceAddress   (u64)
 *   +0x10 TargetAddress   (u64)  always in IoGetCurrentProcess()
 *   +0x18 Size            (u64)
 *
 * PreviousMode is forced to KernelMode, so kernel virtual addresses are not
 * rejected.  Kernel VAs are mapped in every process, so passing our own PID
 * turns this into arbitrary kernel<->user copy that runs through the kernel's
 * own copy routine.  This is important: the sibling 0x222044 "write" IOCTL is
 * a raw memmove(kernel dst, *user* src) and faults with CR4.SMAP set, so it is
 * deliberately not used. */
#define WN_DEVICE    "\\\\.\\WinNotify"
#define WN_COPY      0x222060u

/* PSKD64.SYS (PCIScope / APSoft) - normal signed driver with a proper
 * DriverUnload, so the service can be stopped and the image retired before the
 * game starts.  IOCTL 0x220044 is METHOD_BUFFERED; the request header is
 * 0xC0 bytes and the inline payload follows at +0xC0:
 *
 *   +0x00 OwnerId   (u32)  1 = direct dispatcher (0x224f0 -> 0x225e4)
 *   +0x28 Status    (u32)  NTSTATUS written by the driver
 *   +0x2C Method    (u32)  0x701E = read kernel VA, 0x701F = write kernel VA
 *   +0x34 Size      (u32)  declared request size, must be 0xC0 + length
 *   +0xA4 Address   (u64)
 *   +0xAC Length    (u32)
 *   +0xB0 LogGate   (u16)  0 = quiet
 *   +0xC0 Data      ...
 *
 * The dispatcher validates the address as a canonical kernel VA and probes
 * every page before the copy, so this is a direct kernel read/write, not a
 * physical-memory translation. */
#define PSKD_DEVICE   "\\\\.\\PSKD64"
#define PSKD_IOCTL    0x220044u
#define PSKD_READ     0x701Eu
#define PSKD_WRITE    0x701Fu
#define PSKD_OWNER    1u

/* Preferred load path: keep driver-signature enforcement ON the whole time and
 * instead redirect the two image-validation callbacks that ntoskrnl dispatches
 * through its SeCiCallbacks table, for the duration of the load:
 *
 *   SeCiCallbacks + 0x20 -> ci!CiValidateImageHeader  (MiValidateSectionCreate)
 *   SeCiCallbacks + 0x28 -> ci!CiValidateImageData    (MiValidateImagePfn)
 *
 * Both are pointed at a GuardCF-valid "xor eax,eax; ret" thunk inside ntoskrnl
 * (so this works whether or not kernel CFG is enforced) and restored right
 * after our driver's DriverEntry returns.  Because no validation ever fails,
 * DSE never reads as disabled and CodeIntegrity logs no unsigned-image event.
 *
 * These are the coordinates for the ntoskrnl/ci.dll currently installed; every
 * one of them is re-verified at runtime (slot contents, thunk bytes) and the
 * loader falls back to the g_CiOptions method if anything does not match. */
#define NT_RVA_SECI_CALLBACKS  0x0F05000ULL
#define SECI_OFF_VALIDATE_HDR  0x20
#define SECI_OFF_VALIDATE_DAT  0x28
#define CI_RVA_VALIDATE_HDR    0x05C800ULL
#define CI_RVA_VALIDATE_DAT    0x094BC0ULL

/* GuardCF table entries that are literally "33 C0 C3" (xor eax,eax; ret).
 * The first lives in non-paged .text; the others are kept as fallbacks. */
static const unsigned long long g_zero_stub_rva[] = {
    0x048DCF0ULL,   /* ntoskrnl .text  */
    0x0A9E820ULL,   /* ntoskrnl PAGE   */
    0x0B66700ULL    /* ntoskrnl PAGELK */
};

typedef struct {
    unsigned long long secicb;
    unsigned long long orig_hdr;
    unsigned long long orig_dat;
    unsigned long long stub;
    int active;
} CI_SWAP;

/* RTCore64's MemoryOperation: 48 bytes, 8-byte aligned fields packed at 1.
 * Read = 0x80002048, write = 0x8000204C, size is always 4. */
#pragma pack(push, 1)
typedef struct {
    unsigned long long pad0;
    unsigned long long address;
    unsigned int  pad1;
    unsigned int  offset;
    unsigned int  size;
    unsigned int  data;
    unsigned long long pad2;
    unsigned long long pad3;
} RTC_MEMOP;
#pragma pack(pop)

/* Which borrowed driver currently provides the kernel memory channel:
 *   0 none, 1 RTCore64, 3 signeddrv (WinNotify), 4 PSKD64.
 * (Value 2 was the retired hmpalert vehicle and is no longer produced.) */
static int      g_kbe;
static char     g_wn_service[64];
static char     g_pskd_service[64];
static unsigned long g_nt_last;              /* last NtLoad/UnloadDriver status */

static HANDLE g_wn   = INVALID_HANDLE_VALUE;
static HANDLE g_rtc  = INVALID_HANDLE_VALUE;
static HANDLE g_pskd = INVALID_HANDLE_VALUE;
static int    g_ready_cached;

/* Random per-load service names.  A fixed name ("rrspdrv", "rtvuln") is a
 * static signature an anti-cheat can blacklist, and the key can stay visible
 * for the whole session because a hidden image cannot be stopped to release
 * it.  Both names are generated before anything is registered. */
static char g_drv_service[64];
static char g_rtc_service[64];

static void make_service(char* out, size_t cap, const char* prefix) {
    unsigned long long r = GetTickCount64() ^
        ((unsigned long long)GetCurrentProcessId() << 16) ^
        (unsigned long long)(ULONG_PTR)out;
    _snprintf_s(out, cap, _TRUNCATE, "%s%08x", prefix,
                (unsigned)(r ^ (r >> 32)));
}
static void make_drv_service(void) {
    make_service(g_drv_service, sizeof g_drv_service, "kbd");
}
static void make_rtc_service(void) {
    make_service(g_rtc_service, sizeof g_rtc_service, "msi");
}
static void make_pskd_service(void) {
    make_service(g_pskd_service, sizeof g_pskd_service, "pci");
}

/* ----------------------------------------------------------------------- */
/* small helpers                                                           */
/* ----------------------------------------------------------------------- */
static int enable_privilege(const char* name) {
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;
    if (!LookupPrivilegeValueA(NULL, name, &luid)) {
        CloseHandle(tok);
        return 0;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, NULL, NULL);
    CloseHandle(tok);
    return GetLastError() == ERROR_SUCCESS;
}

static int find_rel(const char* exe_dir, const char* rel, char* out, DWORD cap) {
    char path[MAX_PATH * 2];
    if (rel[0] == '\\' || (rel[0] && rel[1] == ':')) {
        if (GetFileAttributesA(rel) != INVALID_FILE_ATTRIBUTES) {
            strncpy_s(out, cap, rel, _TRUNCATE);
            return 1;
        }
        return 0;
    }
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\%s", exe_dir, rel);
    if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
        strncpy_s(out, cap, path, _TRUNCATE);
        return 1;
    }
    return 0;
}

static int find_driver(const char* exe_dir, char* out, DWORD cap) {
    static const char* rel[] = {
        "res\\spoof_drv.sys",
        "spoof_drv.sys",
        "driver\\spoof_drv.sys",
        "..\\4_src_spoofer\\driver\\spoof_drv.sys",
        "..\\res\\spoof_drv.sys"
    };
    unsigned i;
    for (i = 0; i < sizeof rel / sizeof rel[0]; ++i)
        if (find_rel(exe_dir, rel[i], out, cap)) return 1;
    return 0;
}

static int find_byovd(const char* exe_dir, char* out, DWORD cap) {
    static const char* rel[] = {
        "byovd\\RTCore64.sys.b64",
        "..\\byovd\\RTCore64.sys.b64",
        "..\\..\\byovd\\RTCore64.sys.b64",
        "res\\RTCore64.sys.b64"
    };
    unsigned i;
    for (i = 0; i < sizeof rel / sizeof rel[0]; ++i)
        if (find_rel(exe_dir, rel[i], out, cap)) return 1;
    return 0;
}

/* Primary vehicle: signeddrv.sys (WinNotify).  A plain .sys is preferred; a
 * base64 copy is accepted too so it can travel with the repo like
 * RTCore64.sys.b64 does. */
static int find_signeddrv(const char* exe_dir, char* out, DWORD cap) {
    static const char* rel[] = {
        "byovd\\signeddrv.sys",
        "..\\byovd\\signeddrv.sys",
        "..\\..\\byovd\\signeddrv.sys",
        "res\\signeddrv.sys",
        "byovd\\signeddrv.sys.b64",
        "..\\byovd\\signeddrv.sys.b64",
        "..\\..\\byovd\\signeddrv.sys.b64",
        "res\\signeddrv.sys.b64"
    };
    unsigned i;
    for (i = 0; i < sizeof rel / sizeof rel[0]; ++i)
        if (find_rel(exe_dir, rel[i], out, cap)) return 1;
    return 0;
}

/* Primary vehicle: PSKD64.SYS (PCIScope).  A normal driver with a real
 * DriverUnload, so stopping the service retires the image instead of leaving
 * it mapped until reboot the way signeddrv's IoCreateDriver wrapper does. */
static int find_pskd(const char* exe_dir, char* out, DWORD cap) {
    static const char* rel[] = {
        "byovd\\PSKD64.SYS",
        "..\\byovd\\PSKD64.SYS",
        "..\\..\\byovd\\PSKD64.SYS",
        "res\\PSKD64.SYS",
        "byovd\\PSKD64.SYS.b64",
        "..\\byovd\\PSKD64.SYS.b64",
        "..\\..\\byovd\\PSKD64.SYS.b64",
        "res\\PSKD64.SYS.b64"
    };
    unsigned i;
    for (i = 0; i < sizeof rel / sizeof rel[0]; ++i)
        if (find_rel(exe_dir, rel[i], out, cap)) return 1;
    return 0;
}

static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const unsigned char* in, DWORD n,
                      unsigned char** out, DWORD* outlen) {
    unsigned char* buf;
    DWORD i, o = 0;
    int quad[4], q = 0;
    if (!in || !n) return 0;
    buf = (unsigned char*)malloc((size_t)n / 4 * 3 + 8);
    if (!buf) return 0;
    for (i = 0; i < n; ++i) {
        int c = in[i];
        int v;
        if (c == '=') break;
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        v = b64val(c);
        if (v < 0) continue;
        quad[q++] = v;
        if (q == 4) {
            buf[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
            buf[o++] = (unsigned char)(((quad[1] & 15) << 4) | (quad[2] >> 2));
            buf[o++] = (unsigned char)(((quad[2] & 3) << 6) | quad[3]);
            q = 0;
        }
    }
    if (q == 2) {
        buf[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
    } else if (q == 3) {
        buf[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
        buf[o++] = (unsigned char)(((quad[1] & 15) << 4) | (quad[2] >> 2));
    }
    *out = buf;
    *outlen = o;
    return o > 0;
}

/* ---- resident staged vehicle ------------------------------------------ */
/* Read-only scan for the exact condition a protected game reports as
 * "unload ~XXXXXXXX.sys before launching the game": a module mapped from a
 * %TEMP% staging name whose file is byte-identical to a known BYOVD vehicle.
 * Our own image uses the same staging scheme, but its file is deleted once the
 * channel answers and its bytes differ, so it is never reported. */

typedef struct {
    unsigned long Count;
    unsigned long Pad;
    struct {
        UINT_PTR Section;
        UINT_PTR MappedBase;
        UINT_PTR ImageBase;
        unsigned long ImageSize;
        unsigned long Flags;
        unsigned short LoadOrderIndex;
        unsigned short InitOrderIndex;
        unsigned short LoadCount;
        unsigned short OffsetToFileName;
        unsigned char FullPath[256];
    } Mod[1];
} SP_SYS_MODS;

/* Read a vehicle .sys or its .b64 form into memory. */
static int vehicle_bytes(const char* src, unsigned char** out, size_t* outlen) {
    const char* dot;
    unsigned char* raw = NULL;
    size_t n = 0;
    *out = NULL;
    *outlen = 0;
    if (!sp_file_read(src, (void**)&raw, &n) || !n) {
        free(raw);
        return 0;
    }
    dot = strrchr(src, '.');
    if (dot && _stricmp(dot, ".b64") == 0) {
        DWORD dl = 0;
        int ok = b64_decode(raw, (DWORD)n, out, &dl);
        free(raw);
        if (!ok) return 0;
        *outlen = dl;
        return 1;
    }
    *out = raw;
    *outlen = n;
    return 1;
}

int sp_resident_vehicle(char* name, DWORD cap) {
    typedef long (__stdcall *NTQSI)(unsigned long, void*, unsigned long,
                                    unsigned long*);
    HMODULE nt;
    NTQSI qsi;
    unsigned char *v1 = NULL, *v2 = NULL, *v3 = NULL;
    size_t n1 = 0, n2 = 0, n3 = 0;
    char exe[MAX_PATH], veh[MAX_PATH];
    void* buf = NULL;
    unsigned long size = 1u << 20, st = 0xC0000001u;
    int found = 0;

    if (name && cap) name[0] = 0;
    sp_exe_dir(exe, sizeof exe);
    if (find_signeddrv(exe, veh, sizeof veh)) vehicle_bytes(veh, &v1, &n1);
    if (find_byovd(exe, veh, sizeof veh)) vehicle_bytes(veh, &v2, &n2);
    if (find_pskd(exe, veh, sizeof veh)) vehicle_bytes(veh, &v3, &n3);
    if ((!v1 || !n1) && (!v2 || !n2) && (!v3 || !n3)) return 0;

    nt = GetModuleHandleA("ntdll.dll");
    if (!nt) nt = LoadLibraryA("ntdll.dll");
    qsi = nt ? (NTQSI)(void*)GetProcAddress(nt, "NtQuerySystemInformation") : NULL;
    if (qsi) {
        unsigned tries;
        for (tries = 0; tries < 8; ++tries) {
            buf = malloc(size);
            if (!buf) break;
            st = (unsigned long)qsi(11 /* SystemModuleInformation */, buf, size,
                                    &size);
            if (st != 0xC0000004u) break;
            free(buf);
            buf = NULL;
        }
    }
    if (buf && st == 0) {
        SP_SYS_MODS* m = (SP_SYS_MODS*)buf;
        unsigned long i;
        for (i = 0; i < m->Count; ++i) {
            const char* path = (const char*)m->Mod[i].FullPath;
            const char* base = strrchr(path, '\\');
            unsigned char* fb = NULL;
            size_t fn = 0;
            char disk[MAX_PATH];
            size_t bl;
            base = base ? base + 1 : path;
            if (base[0] != '~') continue;
            bl = strlen(base);
            if (bl < 5 || _stricmp(base + bl - 4, ".sys") != 0) continue;
            /* \??\C:\... is the NT form; CreateFileW wants the plain path. */
            if (strncmp(path, "\\??\\", 4) == 0) path += 4;
            _snprintf_s(disk, sizeof disk, _TRUNCATE, "%s", path);
            if (!sp_file_read(disk, (void**)&fb, &fn) || !fn) {
                free(fb);
                continue;
            }
            if ((v1 && fn == n1 && memcmp(fb, v1, n1) == 0) ||
                (v2 && fn == n2 && memcmp(fb, v2, n2) == 0) ||
                (v3 && fn == n3 && memcmp(fb, v3, n3) == 0)) {
                if (name && cap) _snprintf_s(name, cap, _TRUNCATE, "%s", base);
                found = 1;
                free(fb);
                break;
            }
            free(fb);
        }
    }
    free(buf);
    free(v1);
    free(v2);
    free(v3);
    return found;
}

/* Delete staged `%TEMP%\~XXXXXXXX.sys` files left by an earlier run once their
 * image is gone.  A staged file that is still mapped cannot be deleted and is
 * reported instead. */
static void cleanup_stale_stages(const char* exe_dir, int verbose) {
    unsigned char* img[4] = { NULL, NULL, NULL, NULL };
    size_t len[4] = { 0, 0, 0, 0 };
    char tmp[MAX_PATH], pat[MAX_PATH], src[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    unsigned i, n = 0;

    if (find_driver(exe_dir, src, sizeof src)) {
        vehicle_bytes(src, &img[n], &len[n]);
        if (img[n] && len[n]) ++n;
    }
    if (find_signeddrv(exe_dir, src, sizeof src)) {
        vehicle_bytes(src, &img[n], &len[n]);
        if (img[n] && len[n]) ++n;
    }
    if (find_byovd(exe_dir, src, sizeof src)) {
        vehicle_bytes(src, &img[n], &len[n]);
        if (img[n] && len[n]) ++n;
    }
    if (find_pskd(exe_dir, src, sizeof src)) {
        vehicle_bytes(src, &img[n], &len[n]);
        if (img[n] && len[n]) ++n;
    }
    if (!n) return;
    if (!GetTempPathA(MAX_PATH, tmp)) {
        for (i = 0; i < n; ++i) free(img[i]);
        return;
    }
    _snprintf_s(pat, sizeof pat, _TRUNCATE, "%s~*.sys", tmp);
    h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            char file[MAX_PATH];
            unsigned char* fb = NULL;
            size_t fn = 0;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            _snprintf_s(file, sizeof file, _TRUNCATE, "%s%s", tmp, fd.cFileName);
            if (!sp_file_read(file, (void**)&fb, &fn) || !fn) {
                free(fb);
                continue;
            }
            for (i = 0; i < n; ++i)
                if (fn == len[i] && memcmp(fb, img[i], fn) == 0) break;
            free(fb);
            if (i == n) continue;
            if (DeleteFileA(file)) {
                if (verbose)
                    sp_log(SP_LOG_INFO, "driver: removed stale stage %s",
                           fd.cFileName);
            } else {
                sp_log(SP_LOG_WARN,
                       "driver: stale stage %s is still mapped by a resident "
                       "image; reboot to remove it", fd.cFileName);
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    for (i = 0; i < n; ++i) free(img[i]);
}

/* Find a named PE section in a file and return its RVA and virtual size. */
static int pe_section(const char* path, const char* want,
                      DWORD* out_rva, DWORD* out_vsize) {
    unsigned char* b = NULL;
    size_t n = 0;
    DWORD pe, nsec, optsz, sec, i;
    if (!sp_file_read(path, (void**)&b, &n) || n < 0x100) {
        free(b);
        return 0;
    }
    pe = *(DWORD*)(b + 0x3C);
    if (pe + 0x18 > n || *(DWORD*)(b + pe) != 0x00004550u) {
        free(b);
        return 0;
    }
    nsec = *(WORD*)(b + pe + 6);
    optsz = *(WORD*)(b + pe + 20);
    sec = pe + 24 + optsz;
    for (i = 0; i < nsec; ++i) {
        unsigned char* s = b + sec + (size_t)i * 40;
        char name[9];
        if (sec + (size_t)i * 40 + 40 > n) break;
        memcpy(name, s, 8);
        name[8] = 0;
        if (_stricmp(name, want) == 0) {
            *out_vsize = *(DWORD*)(s + 8);
            *out_rva = *(DWORD*)(s + 12);
            free(b);
            return 1;
        }
    }
    free(b);
    return 0;
}

/* Kernel base of ci.dll through the loaded-module list.  EnumDeviceDrivers is
 * backed by PsLoadedModuleList and needs no handle to the kernel. */
static unsigned long long ci_base(void) {
    HMODULE mods[1024];
    DWORD need = 0, count, i;
    if (!EnumDeviceDrivers(mods, sizeof mods, &need)) return 0;
    count = need / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    for (i = 0; i < count; ++i) {
        char name[MAX_PATH];
        if (GetDeviceDriverBaseNameA(mods[i], name, sizeof name) &&
            _stricmp(name, "ci.dll") == 0)
            return (unsigned long long)(ULONG_PTR)mods[i];
    }
    return 0;
}

/* Kernel base of ntoskrnl through the same list.  The module is reported as
 * ntoskrnl.exe on a normal boot, ntkrnlmp/ntkrnlpa on some builds. */
static unsigned long long nt_base(void) {
    HMODULE mods[1024];
    DWORD need = 0, count, i;
    if (!EnumDeviceDrivers(mods, sizeof mods, &need)) return 0;
    count = need / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    for (i = 0; i < count; ++i) {
        char name[MAX_PATH];
        if (GetDeviceDriverBaseNameA(mods[i], name, sizeof name) &&
            (_strnicmp(name, "ntoskrnl", 8) == 0 ||
             _strnicmp(name, "ntkrnl", 6) == 0))
            return (unsigned long long)(ULONG_PTR)mods[i];
    }
    return 0;
}

/* A kernel pointer must be canonical and non-null before we hand it to the
 * borrowed driver's raw dereference. */
static int kern_ptr_ok(unsigned long long p) {
    return p >= 0xFFFF000000000000ULL && p != 0xFFFFFFFFFFFFFFFFULL;
}

/* ----------------------------------------------------------------------- */
/* service helpers                                                         */
/* ----------------------------------------------------------------------- */
static SC_HANDLE scm_open(void) {
    return OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
}

/* ---- raw loader -------------------------------------------------------- */
/* Creating a service through the SCM makes services.exe append event 7045
 * ("A new service was installed") to the System log, and that record survives
 * deletion of the service.  EAC's service enumerates the log, so the primary
 * path here writes the same service key directly and calls NtLoadDriver; the
 * kernel reads the key without SCM ever seeing an install.  SCM remains the
 * fallback when NtLoadDriver refuses (e.g. a policy that requires SCM). */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SP_USTR;

typedef LONG (NTAPI *NT_DRV_CALL)(SP_USTR*);

static NT_DRV_CALL nt_drv_call(const char* name) {
    HMODULE n = GetModuleHandleA("ntdll.dll");
    if (!n) n = LoadLibraryA("ntdll.dll");
    if (!n) return NULL;
    return (NT_DRV_CALL)GetProcAddress(n, name);
}

static int nt_driver_call(const char* service, int unload) {
    char key[512];
    wchar_t w[512];
    SP_USTR us;
    NT_DRV_CALL fn;
    LONG st;
    unsigned i, n;
    fn = nt_drv_call(unload ? "NtUnloadDriver" : "NtLoadDriver");
    if (!fn) return 0;
    _snprintf_s(key, sizeof key, _TRUNCATE,
                "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s",
                service);
    n = (unsigned)strlen(key);
    if (n > 500) return 0;
    for (i = 0; i < n; ++i) w[i] = (wchar_t)(unsigned char)key[i];
    w[n] = 0;
    us.Length = (USHORT)(n * 2);
    us.MaximumLength = (USHORT)((n + 1) * 2);
    us.Buffer = w;
    st = fn(&us);
    g_nt_last = (unsigned long)st;
    if (st >= 0) return 1;
    if ((unsigned long)st == 0xC000010Eu) return 1;  /* already loaded */
    return 0;
}

static void svc_key_name(const char* name, char* out, size_t cap) {
    _snprintf_s(out, cap, _TRUNCATE,
                "SYSTEM\\CurrentControlSet\\Services\\%s", name);
}

static int svc_install_raw(const char* name, const char* path) {
    char key[512], img[MAX_PATH + 8];
    HKEY k;
    DWORD disp = 0, type = 1 /* kernel driver */, start = 3 /* demand */;
    DWORD errc = 1 /* normal */;
    LONG r;
    svc_key_name(name, key, sizeof key);
    r = RegCreateKeyExA(HKEY_LOCAL_MACHINE, key, 0, NULL, 0,
                        KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                        NULL, &k, &disp);
    if (r != ERROR_SUCCESS) return 0;
    /* NtLoadDriver expects the native path form; a bare DOS path is only
     * translated by the SCM. */
    _snprintf_s(img, sizeof img, _TRUNCATE, "\\??\\%s", path);
    r = RegSetValueExA(k, "ImagePath", 0, REG_EXPAND_SZ,
                       (const BYTE*)img, (DWORD)strlen(img) + 1);
    RegSetValueExA(k, "Type", 0, REG_DWORD, (const BYTE*)&type, 4);
    RegSetValueExA(k, "Start", 0, REG_DWORD, (const BYTE*)&start, 4);
    RegSetValueExA(k, "ErrorControl", 0, REG_DWORD, (const BYTE*)&errc, 4);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

static void svc_delete_raw(const char* name) {
    char key[512];
    svc_key_name(name, key, sizeof key);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, key);
}

static void svc_repoint_raw(const char* name) {
    char key[512];
    HKEY k;
    const char* img = "\\SystemRoot\\System32\\drivers\\disk.sys";
    DWORD start = 4 /* disabled */;
    svc_key_name(name, key, sizeof key);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, key, 0,
                      KEY_SET_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;
    RegSetValueExA(k, "ImagePath", 0, REG_EXPAND_SZ,
                   (const BYTE*)img, (DWORD)strlen(img) + 1);
    RegSetValueExA(k, "Start", 0, REG_DWORD, (const BYTE*)&start, 4);
    RegCloseKey(k);
}

static int svc_install(const char* name, const char* path) {
    int tries;
    if (svc_install_raw(name, path)) return 1;
    for (tries = 0; tries < 20; ++tries) {
        SC_HANDLE scm = scm_open();
        SC_HANDLE svc;
        DWORD err;
        if (!scm) return 0;
        svc = CreateServiceA(scm, name, name, SERVICE_ALL_ACCESS,
                             SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                             SERVICE_ERROR_IGNORE, path, NULL, NULL, NULL, NULL,
                             NULL);
        if (svc) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
        err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            /* A stale registration (crash between install and cleanup).  Point
             * it at the current image instead of failing the load. */
            svc = OpenServiceA(scm, name, SERVICE_CHANGE_CONFIG);
            if (svc) {
                ChangeServiceConfigA(svc, SERVICE_NO_CHANGE,
                                     SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                                     path, NULL, NULL, NULL, NULL, NULL, NULL);
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return 1;
            }
        }
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_MARKED_FOR_DELETE) {
            Sleep(200);
            continue;
        }
        return 0;
    }
    return 0;
}

static int svc_start(const char* name) {
    SC_HANDLE scm;
    SC_HANDLE svc;
    int ok = 0;
    /* Raw NtLoadDriver first: no SCM install record. */
    if (nt_driver_call(name, 0)) return 1;
    scm = scm_open();
    if (!scm) return 0;
    svc = OpenServiceA(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
    if (svc) {
        if (StartServiceA(svc, 0, NULL)) ok = 1;
        else if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) ok = 1;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static int svc_running(const char* name) {
    SC_HANDLE scm = scm_open();
    SC_HANDLE svc;
    int ok = 0;
    if (!scm) return 0;
    svc = OpenServiceA(scm, name, SERVICE_QUERY_STATUS);
    if (svc) {
        SERVICE_STATUS st;
        if (QueryServiceStatus(svc, &st) &&
            st.dwCurrentState == SERVICE_RUNNING)
            ok = 1;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

/* Stop and delete.  Used only for the borrowed driver, which has a real
 * unload path; our own image is never stopped. */
static void svc_stop_delete(const char* name) {
    SC_HANDLE scm = scm_open();
    SC_HANDLE svc;
    if (scm) {
        svc = OpenServiceA(scm, name,
                           SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS st;
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    /* If the service was created through the raw path the SCM may not have a
     * handle on it; unload by native call and remove the key directly. */
    (void)nt_driver_call(name, 1);
    svc_delete_raw(name);
}

/* Delete the registration without stopping the image.  After hide_self() the
 * driver object is nameless, so a stop request would fail anyway; deleting the
 * key marks the service for removal at the next boot while the loaded image
 * keeps serving the channel. */
static void svc_delete_only(const char* name) {
    SC_HANDLE scm = scm_open();
    SC_HANDLE svc;
    if (scm) {
        svc = OpenServiceA(scm, name, DELETE);
        if (svc) {
            DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    /* The raw path never registered with the SCM, so the key has to go
     * directly; leaving it would point at the unsigned staging file. */
    svc_delete_raw(name);
}

/* Repoint the running service at a signed system driver before deleting the
 * key, so the registry no longer names our unsigned file.  The loaded image is
 * unaffected; DeleteService then marks the key for removal at the next boot. */
static void svc_repoint(const char* name) {
    SC_HANDLE scm = scm_open();
    SC_HANDLE svc;
    if (scm) {
        svc = OpenServiceA(scm, name, SERVICE_CHANGE_CONFIG);
        if (svc) {
            ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED,
                                 SERVICE_NO_CHANGE,
                                 "\\SystemRoot\\System32\\drivers\\disk.sys",
                                 NULL, NULL, NULL, NULL, NULL, NULL);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    svc_repoint_raw(name);
}

/* Remove a staged file.  A loaded kernel image may hold the file open until it
 * is stopped, so fall back to a delete-on-reboot entry instead of leaving the
 * .sys in ProgramData forever. */
static void delete_or_schedule(const char* path) {
    if (!path || !path[0]) return;
    if (DeleteFileA(path)) return;
    MoveFileExA(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
}

/* The borrowed image is unloaded before this runs, but the I/O manager can drop
 * the last section reference a moment later.  Retry briefly so the staged .sys
 * really disappears instead of lingering on disk until reboot. */
static void remove_staged(const char* path) {
    int i;
    if (!path || !path[0]) return;
    for (i = 0; i < 20; ++i) {
        if (DeleteFileA(path)) return;
        Sleep(50);
    }
    MoveFileExA(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
}

/* ----------------------------------------------------------------------- */
/* RTCore64 access                                                         */
/* ----------------------------------------------------------------------- */
/* ---- signeddrv (WinNotify) memory primitive --------------------------- */
static int wn_open(void) {
    g_wn = CreateFileA(WN_DEVICE, GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
    return g_wn != INVALID_HANDLE_VALUE;
}

#pragma pack(push, 1)
typedef struct {
    unsigned int       pid;   /* +0x00 source process id */
    unsigned int       pad;   /* +0x04 */
    unsigned long long src;   /* +0x08 source address */
    unsigned long long dst;   /* +0x10 target address (current process) */
    unsigned long long len;   /* +0x18 byte count */
} WN_COPY_REQ;                /* 0x20 bytes */
#pragma pack(pop)

/* Copy through MmCopyVirtualMemory.  Both source and target live in the
 * current process, so a user buffer and a kernel VA can be crossed in either
 * direction; kernel VAs are mapped in every process, so our own PID is a valid
 * source even when the copy reads/writes the kernel half. */
static int wn_copy(unsigned long long src, unsigned long long dst,
                   unsigned long long len) {
    WN_COPY_REQ r;
    DWORD ret = 0;
    if (g_wn == INVALID_HANDLE_VALUE || !len) return 0;
    memset(&r, 0, sizeof r);
    r.pid = GetCurrentProcessId();
    r.src = src;
    r.dst = dst;
    r.len = len;
    return DeviceIoControl(g_wn, WN_COPY, &r, sizeof r, NULL, 0, &ret, NULL) != 0;
}

/* Read a kernel VA into a caller buffer / write a caller buffer to a kernel VA. */
static int wn_read_mem(unsigned long long addr, void* buf, unsigned size) {
    return wn_copy(addr, (unsigned long long)(ULONG_PTR)buf, size);
}

static int wn_write_mem(unsigned long long addr, const void* buf, unsigned size) {
    return wn_copy((unsigned long long)(ULONG_PTR)buf, addr, size);
}

static int wn_write(unsigned long long addr, const void* src, unsigned size) {
    return wn_write_mem(addr, src, size);
}

static int wn_probe(void) {
    unsigned long long base = nt_base();
    unsigned short mz = 0;
    if (!kern_ptr_ok(base)) return 0;
    if (!wn_read_mem(base, &mz, sizeof mz)) return 0;
    return mz == 0x5A4D;                 /* 'M' 'Z' */
}

static void wn_close(void) {
    if (g_wn != INVALID_HANDLE_VALUE) CloseHandle(g_wn);
    g_wn = INVALID_HANDLE_VALUE;
}

/* ---- PSKD64 kernel-VA read/write --------------------------------------- */
static int pskd_open(void) {
    g_pskd = CreateFileA(PSKD_DEVICE, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, 0, NULL);
    return g_pskd != INVALID_HANDLE_VALUE;
}

/* One METHOD_BUFFERED request; the driver writes the NTSTATUS into +0x28 and
 * the payload into +0xC0, and completes with Information = declared size. */
static int pskd_rw(unsigned long long addr, void* buf, unsigned len, int write) {
    unsigned char req[0x200];
    DWORD total = 0xC0 + len, ret = 0;
    if (g_pskd == INVALID_HANDLE_VALUE || !len) return 0;
    if (len > sizeof req - 0xC0) return 0;
    memset(req, 0, total);
    *(unsigned int*)(req + 0x00) = PSKD_OWNER;
    *(unsigned int*)(req + 0x2C) = write ? PSKD_WRITE : PSKD_READ;
    *(unsigned int*)(req + 0x34) = total;
    *(unsigned long long*)(req + 0xA4) = addr;
    *(unsigned int*)(req + 0xAC) = len;
    *(unsigned short*)(req + 0xB0) = 0;
    if (write) memcpy(req + 0xC0, buf, len);
    if (!DeviceIoControl(g_pskd, PSKD_IOCTL, req, total, req, total,
                         &ret, NULL))
        return 0;
    if (*(unsigned int*)(req + 0x28) != 0) return 0;
    if (!write) memcpy(buf, req + 0xC0, len);
    return 1;
}

static int pskd_read_mem(unsigned long long addr, void* buf, unsigned size) {
    return pskd_rw(addr, buf, size, 0);
}

static int pskd_write_mem(unsigned long long addr, const void* buf,
                          unsigned size) {
    return pskd_rw(addr, (void*)buf, size, 1);
}

static int pskd_probe(void) {
    unsigned long long base = nt_base();
    unsigned short mz = 0;
    if (!kern_ptr_ok(base)) return 0;
    if (!pskd_read_mem(base, &mz, sizeof mz)) return 0;
    return mz == 0x5A4D;
}

static void pskd_close(void) {
    if (g_pskd != INVALID_HANDLE_VALUE) CloseHandle(g_pskd);
    g_pskd = INVALID_HANDLE_VALUE;
}

static int rtc_open(void) {
    g_rtc = CreateFileA(RTC_DEVICE, GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, 0, NULL);
    return g_rtc != INVALID_HANDLE_VALUE;
}

static int rtc_read(unsigned long long addr, unsigned int* val) {
    RTC_MEMOP op;
    DWORD ret = 0;
    if (g_kbe == 3)
        return wn_read_mem(addr, val, 4);
    if (g_kbe == 4)
        return pskd_read_mem(addr, val, 4);
    if (g_rtc == INVALID_HANDLE_VALUE) return 0;
    memset(&op, 0, sizeof op);
    op.address = addr;
    op.size = 4;
    if (!DeviceIoControl(g_rtc, RTC_READ, &op, sizeof op, &op, sizeof op,
                         &ret, NULL))
        return 0;
    *val = op.data;
    return 1;
}

static int rtc_write(unsigned long long addr, unsigned int val) {
    RTC_MEMOP op;
    DWORD ret = 0;
    if (g_kbe == 3)
        return wn_write(addr, &val, 4);
    if (g_kbe == 4)
        return pskd_write_mem(addr, &val, 4);
    if (g_rtc == INVALID_HANDLE_VALUE) return 0;
    memset(&op, 0, sizeof op);
    op.address = addr;
    op.size = 4;
    op.data = val;
    return DeviceIoControl(g_rtc, RTC_WRITE, &op, sizeof op, &op, sizeof op,
                           &ret, NULL) != 0;
}

static void rtc_close(void) {
    if (g_rtc != INVALID_HANDLE_VALUE) CloseHandle(g_rtc);
    g_rtc = INVALID_HANDLE_VALUE;
}

/* RTCore64 moves four bytes at a time, so 64-bit values are split. */
static int rtc_read64(unsigned long long addr, unsigned long long* out) {
    unsigned int lo = 0, hi = 0;
    if (!rtc_read(addr, &lo) || !rtc_read(addr + 4, &hi)) return 0;
    *out = ((unsigned long long)hi << 32) | lo;
    return 1;
}

static int rtc_write64(unsigned long long addr, unsigned long long val) {
    unsigned int lo = (unsigned int)val;
    unsigned int hi = (unsigned int)(val >> 32);
    /* high half first: if it is unchanged this leaves the pointer valid. */
    if (!rtc_write(addr + 4, hi)) return 0;
    if (!rtc_write(addr, lo)) return 0;
    return 1;
}

/* ----------------------------------------------------------------------- */
/* callback-swap load path                                                 */
/* ----------------------------------------------------------------------- */

/* Install the zero-return thunk over both image-validation slots.  Returns 1
 * only if the slots match this build and the writes read back cleanly. */
static int ci_swap_begin(unsigned long long nt, unsigned long long ci,
                         CI_SWAP* s, int verbose) {
    unsigned long long hdr = 0, dat = 0, cand = 0, back = 0;
    unsigned int code = 0;
    unsigned i;

    memset(s, 0, sizeof *s);
    if (!kern_ptr_ok(nt) || !kern_ptr_ok(ci)) return 0;

    s->secicb = nt + NT_RVA_SECI_CALLBACKS;
    if (!rtc_read64(s->secicb + SECI_OFF_VALIDATE_HDR, &hdr) ||
        !rtc_read64(s->secicb + SECI_OFF_VALIDATE_DAT, &dat))
        return 0;

    if (hdr != ci + CI_RVA_VALIDATE_HDR || dat != ci + CI_RVA_VALIDATE_DAT) {
        if (verbose)
            sp_log(SP_LOG_WARN,
                   "driver: SeCiCallbacks layout does not match this build "
                   "(hdr=0x%llx dat=0x%llx ci=0x%llx); using g_CiOptions path",
                   hdr, dat, ci);
        return 0;
    }

    for (i = 0; i < sizeof g_zero_stub_rva / sizeof g_zero_stub_rva[0]; ++i) {
        unsigned long long a = nt + g_zero_stub_rva[i];
        if (rtc_read(a, &code) && (code & 0x00FFFFFFu) == 0x00C3C033u) {
            cand = a;                       /* 33 C0 C3 == xor eax,eax; ret */
            break;
        }
    }
    if (!cand) {
        if (verbose)
            sp_log(SP_LOG_WARN,
                   "driver: no zero-return thunk found in ntoskrnl; "
                   "using g_CiOptions path");
        return 0;
    }

    s->orig_hdr = hdr;
    s->orig_dat = dat;
    s->stub = cand;

    if (!rtc_write64(s->secicb + SECI_OFF_VALIDATE_HDR, cand)) return 0;
    if (!rtc_write64(s->secicb + SECI_OFF_VALIDATE_DAT, cand) ||
        !rtc_read64(s->secicb + SECI_OFF_VALIDATE_HDR, &back) || back != cand ||
        !rtc_read64(s->secicb + SECI_OFF_VALIDATE_DAT, &back) || back != cand) {
        rtc_write64(s->secicb + SECI_OFF_VALIDATE_HDR, hdr);
        rtc_write64(s->secicb + SECI_OFF_VALIDATE_DAT, dat);
        return 0;
    }

    s->active = 1;
    if (verbose)
        sp_log(SP_LOG_INFO,
               "driver: image-validation callbacks -> zero-return thunk "
               "0x%llx (DSE stays enabled)", cand);
    return 1;
}

/* Restore both slots; safe to call more than once. */
static void ci_swap_end(CI_SWAP* s, int verbose) {
    unsigned long long back = 0;
    int okh, okd;
    if (!s->active) return;
    okh = rtc_write64(s->secicb + SECI_OFF_VALIDATE_HDR, s->orig_hdr);
    okd = rtc_write64(s->secicb + SECI_OFF_VALIDATE_DAT, s->orig_dat);
    s->active = 0;
    if (!okh || !okd ||
        !rtc_read64(s->secicb + SECI_OFF_VALIDATE_HDR, &back) ||
        back != s->orig_hdr) {
        sp_log(SP_LOG_ERR,
               "driver: CANNOT RESTORE SeCiCallbacks - REBOOT NOW");
        return;
    }
    if (verbose)
        sp_log(SP_LOG_OK,
               "driver: image-validation callbacks restored (DSE never off)");
}

/* Stage, register and start our image.  Leaves the service registered on
 * success (the caller deletes the key once the channel answers). */
static int start_our_driver(const char* drv, char* staged, DWORD staged_cap,
                            int verbose) {
    char tmp[MAX_PATH];
    DWORD n;
    (void)verbose;
    n = GetTempPathA(MAX_PATH, tmp);
    if (!n || n >= MAX_PATH) {
        sp_log(SP_LOG_ERR, "driver: cannot resolve %%TEMP%%");
        return 0;
    }
    /* Random name in %TEMP% instead of a fixed path: the mapped file stays
     * locked until reboot, so its path and name are the only thing we can keep
     * off an anti-cheat's static list. */
    _snprintf_s(staged, staged_cap, _TRUNCATE, "%s~%08x.sys", tmp,
                (unsigned)sp_rand32());
    if (!CopyFileA(drv, staged, FALSE)) {
        sp_log(SP_LOG_ERR, "driver: cannot stage %s (%lu)", staged,
               GetLastError());
        return 0;
    }
    svc_stop_delete(g_drv_service);
    if (!svc_install(g_drv_service, staged)) {
        sp_log(SP_LOG_ERR, "driver: cannot register %s (%lu)", g_drv_service,
               GetLastError());
        return 0;
    }
    if (!svc_start(g_drv_service)) {
        sp_log(SP_LOG_ERR, "driver: SCM refused %s (%lu)", g_drv_service,
               GetLastError());
        return 0;
    }
    return 1;
}

/* Stage a borrowed driver (plain .sys or base64) to a random %TEMP% name and
 * start it as a demand kernel service under `service`.  On success the service
 * is running and `staged` names the file; the caller stops/deletes it once the
 * memory primitive is no longer needed. */
static int byovd_stage_start(const char* src, const char* service,
                             char* staged, DWORD staged_cap, int verbose) {
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmp);
    const char* dot = strrchr(src, '.');
    int is_b64 = dot && _stricmp(dot, ".b64") == 0;
    if (!n || n >= MAX_PATH) {
        sp_log(SP_LOG_ERR, "driver: cannot resolve %%TEMP%%");
        return 0;
    }
    _snprintf_s(staged, staged_cap, _TRUNCATE, "%s~%08x.sys", tmp,
                (unsigned)sp_rand32());
    if (is_b64) {
        unsigned char* raw = NULL;
        unsigned char* img = NULL;
        size_t rawlen = 0;
        DWORD img_len = 0;
        if (!sp_file_read(src, (void**)&raw, &rawlen)) {
            sp_log(SP_LOG_ERR, "driver: cannot read %s", src);
            return 0;
        }
        if (!b64_decode(raw, (DWORD)rawlen, &img, &img_len)) {
            free(raw);
            sp_log(SP_LOG_ERR, "driver: cannot decode %s", src);
            return 0;
        }
        free(raw);
        if (!sp_file_write(staged, img, img_len)) {
            free(img);
            sp_log(SP_LOG_ERR, "driver: cannot stage %s", staged);
            return 0;
        }
        free(img);
    } else if (!CopyFileA(src, staged, FALSE)) {
        sp_log(SP_LOG_ERR, "driver: cannot stage %s (%lu)", src, GetLastError());
        return 0;
    }
    svc_stop_delete(service);
    if (!svc_install(service, staged)) {
        sp_log(SP_LOG_ERR, "driver: cannot register %s (%lu)", service,
               GetLastError());
        delete_or_schedule(staged);
        return 0;
    }
    if (!svc_start(service)) {
        sp_log(SP_LOG_ERR, "driver: cannot start %s (nt=0x%08lx)", service,
               g_nt_last);
        svc_stop_delete(service);
        delete_or_schedule(staged);
        return 0;
    }
    if (verbose)
        sp_log(SP_LOG_INFO, "driver: borrowed %s started as %s", src, service);
    return 1;
}

/* ----------------------------------------------------------------------- */
/* load attempt                                                            */
/* ----------------------------------------------------------------------- */

/* Locate ci!g_CiOptions through the CiPolicy section.  Its RVA comes from the
 * on-disk ci.dll (stable across builds); the live dword sits at +4, but a
 * build that moved it is covered by probing the first few dwords.  Reads go
 * through whichever primitive g_kbe currently selects, so this must run after
 * a vehicle is up. */
static int resolve_gci(unsigned long long ci, DWORD rva, DWORD vsz,
                       unsigned long long* addr, unsigned int* stock) {
    static const DWORD order[] = { 4, 0, 8, 12, 16 };
    unsigned i;
    if (vsz < 20) return 0;
    for (i = 0; i < sizeof order / sizeof order[0]; ++i) {
        unsigned int v = 0;
        unsigned long long a = ci + rva + order[i];
        if (a < ci) continue;
        if (rtc_read(a, &v) && v) {
            *addr = a;
            *stock = v;
            return 1;
        }
    }
    return 0;
}

/* One complete load attempt through the primitive g_kbe selects.  Preferred
 * path swaps the image-validation callbacks (DSE never reads as disabled);
 * fallback zeroes ci!g_CiOptions.  Enforcement is restored on every path,
 * including when our image fails to start.  Returns 1 iff our image started. */
static int ci_load_attempt(unsigned long long nt, unsigned long long ci,
                           unsigned long long gci, const char* drv,
                           char* staged, DWORD cap, int verbose) {
    CI_SWAP swap;
    unsigned int stock = 0, verify = 0;
    int started;

    memset(&swap, 0, sizeof swap);
    if (ci_swap_begin(nt, ci, &swap, verbose)) {
        started = start_our_driver(drv, staged, cap, verbose);
        ci_swap_end(&swap, verbose);
        return started;
    }

    if (!gci || !rtc_read(gci, &stock)) {
        sp_log(SP_LOG_ERR, "driver: cannot read ci!g_CiOptions");
        return 0;
    }
    if (verbose)
        sp_log(SP_LOG_INFO, "driver: stock g_CiOptions = 0x%08x", stock);
    if (!rtc_write(gci, 0)) {
        sp_log(SP_LOG_ERR, "driver: cannot write g_CiOptions");
        return 0;
    }
    if (!rtc_read(gci, &verify) || verify != 0) {
        sp_log(SP_LOG_WARN,
               "driver: g_CiOptions write did not stick (read back 0x%08x); "
               "this vehicle is read-only or KDP-protected", verify);
        return 0;
    }
    started = start_our_driver(drv, staged, cap, verbose);
    if (!rtc_write(gci, stock)) {
        sp_log(SP_LOG_ERR, "driver: CANNOT RESTORE g_CiOptions - REBOOT NOW");
        return 0;
    }
    if (!rtc_read(gci, &verify) || verify != stock) {
        sp_log(SP_LOG_ERR,
               "driver: g_CiOptions restore mismatch (0x%08x != 0x%08x) - "
               "REBOOT NOW", verify, stock);
        return 0;
    }
    if (verbose)
        sp_log(SP_LOG_OK, "driver: g_CiOptions restored to 0x%08x", verify);
    return started;
}

/* ----------------------------------------------------------------------- */
/* public entry points                                                     */
/* ----------------------------------------------------------------------- */
int sp_driver_ready(void) {
    SP_REP rep;
    if (g_ready_cached) return 1;
    if (!sp_chan_probe(300, &rep)) return 0;
    if (rep.reserved != SP_PROTO) return 0;
    g_ready_cached = 1;
    return 1;
}

void sp_driver_unload_hint(void) {
    if (!sp_driver_ready()) return;
    sp_chan_stop();
    g_ready_cached = 0;
    sp_log(SP_LOG_INFO,
           "driver: worker stopped and hooks removed; the hidden image itself "
           "stays resident until reboot");
}

int sp_driver_load(const char* exe_dir, int verbose) {
    char drv[MAX_PATH] = "";
    char vehicle[MAX_PATH] = "";
    char staged_pskd[MAX_PATH] = "";
    char staged_swn[MAX_PATH] = "";
    char staged_rtc[MAX_PATH] = "";
    char staged_ours[MAX_PATH] = "";
    char ci_dll[MAX_PATH];
    unsigned long long ci = 0, nt = 0, gci = 0;
    DWORD rva = 0, vsz = 0;
    unsigned int stock = 0;
    int pskd_started = 0, swn_started = 0, rtc_started = 0, ok = 0, started = 0;
    int pref = 0;               /* 0 auto, 1 PSKD64, 2 signeddrv, 3 RTCore64 */
    SP_REP rep = {0};

    g_kbe = 0;

    /* A vehicle left mapped by an earlier failed run cannot be retired by this
     * process (its service key is gone) and its device name would collide with
     * the new stage.  Refuse before the "already loaded" shortcut, so a second
     * apply in the same boot cannot delete another service key and leave the
     * same module behind. */
    {
        char rv[64];
        if (sp_resident_vehicle(rv, sizeof rv)) {
            sp_log(SP_LOG_ERR,
                   "driver: BYOVD vehicle %s is still resident from an earlier "
                   "run; reboot before loading again", rv);
            return 0;
        }
    }

    if (sp_driver_ready()) {
        if (verbose) sp_log(SP_LOG_INFO, "driver: channel already answers");
        return 1;
    }
    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR,
               "driver: loading the kernel image needs an elevated prompt");
        return 0;
    }
    /* A resident image from an older build answers on the same channel but
     * reports a different protocol.  Loading a second image on top would leave
     * two drivers polling one section, so stop here and ask for a reboot: the
     * old image (and any vehicle it could not unload) cannot be retired. */
    {
        SP_REP stale;
        if (sp_chan_probe(300, &stale) && stale.reserved != SP_PROTO) {
            sp_log(SP_LOG_ERR,
                   "driver: a stale kernel image (protocol 0x%08x, expected "
                   "0x%08x) is resident; reboot before loading this build",
                   stale.reserved, SP_PROTO);
            return 0;
        }
    }
    /* Remove stages left by earlier runs (their files unlock once the image is
     * gone) and refuse to stack a second vehicle on a resident one: the device
     * name would collide and the new stage would not start. */
    cleanup_stale_stages(exe_dir, verbose);
    {
        char rv[64];
        if (sp_resident_vehicle(rv, sizeof rv)) {
            sp_log(SP_LOG_ERR,
                   "driver: BYOVD vehicle %s is still resident from an earlier "
                   "run; reboot before loading again", rv);
            return 0;
        }
    }
    make_drv_service();
    make_rtc_service();
    make_pskd_service();
    make_service(g_wn_service, sizeof g_wn_service, "wnf");
    if (!find_driver(exe_dir, drv, sizeof drv)) {
        sp_log(SP_LOG_ERR,
               "driver: spoof_drv.sys not found (build driver\\build_spoof.bat)");
        return 0;
    }
    /* PSKD64 is the default: a normal driver with a real DriverUnload, so the
     * borrowed image is fully retired before the game starts.  signeddrv is
     * kept as the first fallback (Microsoft-signed, direct kernel-VA copy but
     * an IoCreateDriver wrapper that needs help to unload), and RTCore64 as the
     * last resort.
     *
     * RR_SPOOF_VEHICLE=pskd|swn|rtc overrides the order. */
    {
        const char* p = getenv("RR_SPOOF_VEHICLE");
        if (p && p[0]) {
            if (!_stricmp(p, "rtc") || !_stricmp(p, "rtcore64")) pref = 3;
            else if (!_stricmp(p, "swn") || !_stricmp(p, "signeddrv") ||
                     !_stricmp(p, "winnotify")) pref = 2;
            else if (!_stricmp(p, "pskd") || !_stricmp(p, "pskd64") ||
                     !_stricmp(p, "pci")) pref = 1;
            else if (verbose)
                sp_log(SP_LOG_WARN,
                       "driver: unknown RR_SPOOF_VEHICLE=%s; using auto", p);
        }
    }
    if (!find_pskd(exe_dir, vehicle, sizeof vehicle)) {
        if (!find_signeddrv(exe_dir, vehicle, sizeof vehicle)) {
            if (!find_byovd(exe_dir, vehicle, sizeof vehicle)) {
                sp_log(SP_LOG_ERR,
                       "driver: no byovd vehicle (PSKD64.SYS, signeddrv.sys or "
                       "RTCore64.sys.b64)");
                return 0;
            }
        }
    }
    if (verbose) {
        const char* name = pref == 1 ? "PSKD64" :
                           pref == 2 ? "signeddrv" :
                           pref == 3 ? "RTCore64" : "auto";
        sp_log(SP_LOG_INFO, "driver: image %s", drv);
        sp_log(SP_LOG_INFO, "driver: vehicle preference %s (first found %s)",
               name, vehicle);
    }

    enable_privilege("SeDebugPrivilege");
    enable_privilege("SeLoadDriverPrivilege");

    /* --- resolve kernel bases and the CiPolicy section ----------------- */
    ci = ci_base();
    if (!ci) {
        sp_log(SP_LOG_ERR, "driver: cannot resolve ci.dll base");
        return 0;
    }
    nt = nt_base();
    _snprintf_s(ci_dll, sizeof ci_dll, _TRUNCATE, "%s\\System32\\ci.dll",
                getenv("SystemRoot") ? getenv("SystemRoot") : "C:\\Windows");
    if (!pe_section(ci_dll, "CiPolicy", &rva, &vsz)) {
        sp_log(SP_LOG_ERR, "driver: ci.dll has no CiPolicy section");
        return 0;
    }
    if (verbose) {
        sp_log(SP_LOG_INFO,
               "driver: ci.dll @ 0x%llx CiPolicy RVA 0x%x (vsz 0x%x)",
               ci, rva, vsz);
        sp_log(SP_LOG_INFO, "driver: ntoskrnl @ 0x%llx", nt);
    }

    /* --- primary vehicle: PSKD64 (PCIScope) ---------------------------- */
    /* A normal driver with a real DriverUnload.  It answers a direct kernel
     * read with owner id 1 / method 0x701E; if the stage or probe fails, the
     * whole thing is torn down and signeddrv is tried below. */
    if (!started && pref != 2 && pref != 3) {
        char pskd[MAX_PATH];
        if (!find_pskd(exe_dir, pskd, sizeof pskd)) {
            if (pref == 1) {
                sp_log(SP_LOG_ERR, "driver: byovd\\PSKD64.SYS not found");
                goto fail;
            }
        } else if (!byovd_stage_start(pskd, g_pskd_service, staged_pskd,
                                      sizeof staged_pskd, verbose)) {
            sp_log(SP_LOG_WARN,
                   "driver: PSKD64 unavailable; trying the next vehicle");
            if (pref == 1) goto fail;
        } else {
            pskd_started = 1;
            if (!pskd_open() || !pskd_probe()) {
                sp_log(SP_LOG_WARN,
                       "driver: PSKD64 memory op does not answer; trying the "
                       "next vehicle");
                pskd_close();
                svc_stop_delete(g_pskd_service);
                remove_staged(staged_pskd);
                pskd_started = 0;
                if (pref == 1) goto fail;
            } else {
                g_kbe = 4;
                sp_log(SP_LOG_OK,
                       "driver: PSKD64 answers; attempting the load through it");
                if (!resolve_gci(ci, rva, vsz, &gci, &stock) && verbose)
                    sp_log(SP_LOG_WARN,
                           "driver: CiPolicy dword not readable; callback "
                           "swap only");
                started = ci_load_attempt(nt, ci, gci, drv, staged_ours,
                                          sizeof staged_ours, verbose);
                if (!started) {
                    sp_log(SP_LOG_WARN,
                           "driver: PSKD64 could not complete the load; "
                           "switching to the next vehicle");
                    pskd_close();
                    svc_stop_delete(g_pskd_service);
                    remove_staged(staged_pskd);
                    pskd_started = 0;
                    g_kbe = 0;
                    svc_stop_delete(g_drv_service);
                    if (pref == 1) goto fail;
                }
            }
        }
    }

    /* --- fallback vehicle: signeddrv (WinNotify) ---------------------- */
    /* Only used if its WinNotify memory op actually answers a kernel read.
     * If the stage does not start, the probe fails, or the CI load does not
     * complete, everything is torn down and RTCore64 is tried below. */
    if (!started && pref != 3) {
        char swn[MAX_PATH];
        if (!find_signeddrv(exe_dir, swn, sizeof swn)) {
            if (pref == 2) {
                sp_log(SP_LOG_ERR, "driver: byovd\\signeddrv.sys not found");
                goto fail;
            }
        } else if (!byovd_stage_start(swn, g_wn_service, staged_swn,
                                      sizeof staged_swn, verbose)) {
            sp_log(SP_LOG_WARN,
                   "driver: signeddrv unavailable; using RTCore64");
            if (pref == 2) goto fail;
        } else {
            swn_started = 1;
            if (!wn_open() || !wn_probe()) {
                sp_log(SP_LOG_WARN,
                       "driver: signeddrv memory op does not answer; using "
                       "RTCore64");
                wn_close();
                svc_stop_delete(g_wn_service);
                remove_staged(staged_swn);
                swn_started = 0;
            } else {
                g_kbe = 3;
                sp_log(SP_LOG_OK,
                       "driver: signeddrv WinNotify answers; attempting the "
                       "load through it");
                if (!resolve_gci(ci, rva, vsz, &gci, &stock) && verbose)
                    sp_log(SP_LOG_WARN,
                           "driver: CiPolicy dword not readable; callback "
                           "swap only");
                started = ci_load_attempt(nt, ci, gci, drv, staged_ours,
                                          sizeof staged_ours, verbose);
                if (!started) {
                    sp_log(SP_LOG_WARN,
                           "driver: signeddrv could not complete the load; "
                           "switching to RTCore64");
                    wn_close();
                    svc_stop_delete(g_wn_service);
                    remove_staged(staged_swn);
                    swn_started = 0;
                    g_kbe = 0;
                    svc_stop_delete(g_drv_service);
                    if (pref == 2) goto fail;
                }
            }
        }
    }

    /* --- write vehicle / fallback: RTCore64 ---------------------------- */
    if (!started) {
        if (!find_byovd(exe_dir, vehicle, sizeof vehicle)) {
            sp_log(SP_LOG_ERR, "driver: byovd\\RTCore64.sys.b64 not found");
            goto fail;
        }
        if (!byovd_stage_start(vehicle, g_rtc_service, staged_rtc,
                               sizeof staged_rtc, verbose)) {
            sp_log(SP_LOG_ERR, "driver: cannot start the RTCore64 fallback");
            goto fail;
        }
        rtc_started = 1;
        if (!rtc_open()) {
            sp_log(SP_LOG_ERR, "driver: cannot open \\\\.\\RTCore64 (%lu)",
                   GetLastError());
            goto fail;
        }
        g_kbe = 1;
        if (!resolve_gci(ci, rva, vsz, &gci, &stock)) {
            sp_log(SP_LOG_ERR, "driver: cannot resolve ci!g_CiOptions");
            goto fail;
        }
        started = ci_load_attempt(nt, ci, gci, drv, staged_ours,
                                  sizeof staged_ours, verbose);
        if (!started) goto fail;
    }

    /* --- drop the borrowed vehicle as soon as our image is up ---------- */
    /* Handles close now; the image itself is retired after the channel
     * answers, because signeddrv needs the resident image to unload it. */
    pskd_close();
    wn_close();
    rtc_close();

    /* --- wait for the channel ----------------------------------------- */
    {
        int i;
        for (i = 0; i < 50; ++i) {
            if (sp_chan_probe(200, &rep)) break;
            Sleep(100);
        }
    }
    if (!sp_chan_probe(500, &rep)) {
        sp_log(SP_LOG_ERR,
               "driver: image started but the channel does not answer "
               "(service state %s)", svc_running(g_drv_service) ? "running" : "not running");
        goto fail;
    }
    if (rep.reserved != SP_PROTO) {
        sp_log(SP_LOG_WARN,
               "driver: loaded image reports protocol 0x%08x, expected "
               "0x%08x; reboot to replace the stale image",
               rep.reserved, SP_PROTO);
        goto fail;
    }
    g_ready_cached = 1;
    sp_log(SP_LOG_OK, "driver: kernel image loaded and hidden (protocol 0x%08x)",
           rep.reserved);

    /* --- retire the borrowed vehicle through the resident image -------- */
    /* signeddrv's DriverEntry is IoCreateDriver(NULL, ...), so the service's
     * own driver object has no DriverUnload: NtUnloadDriver leaves the image
     * mapped and the staged file locked.  The channel can patch the object and
     * invoke the real unload routine.  This must happen before the service key
     * is deleted, since NtUnloadDriver resolves it through that key. */
    if (swn_started) {
        int tries;
        for (tries = 0; tries < 5; ++tries) {
            int answered;
            memset(&rep, 0, sizeof rep);
            answered = sp_chan_unload(g_wn_service, &rep, 3000);
            if (answered && rep.stage == SP_ST_UNLOAD_OK)
                break;
            /* 0x94 means a handle was still open when the request arrived.
             * The loader closed its own just before this, so give the I/O
             * manager a moment to run the cleanup and try again. */
            if (!answered || rep.stage != SP_ST_UNLOAD_BUSY) break;
            Sleep(100);
        }
        if (rep.stage == SP_ST_UNLOAD_OK) {
            sp_log(SP_LOG_OK, "driver: borrowed signeddrv unloaded");
        } else {
            sp_log(SP_LOG_WARN,
                   "driver: signeddrv did not unload (stage 0x%02x, status "
                   "0x%08x, primary 0x%llx, created 0x%llx, dev 0x%llx); the "
                   "image stays resident until reboot",
                   rep.stage, (unsigned)rep.status,
                   (unsigned long long)rep.hits,
                   (unsigned long long)rep.blocks,
                   (unsigned long long)rep.physical);
            if (rep.stage == SP_ST_UNLOAD_BUSY)
                sp_log(SP_LOG_WARN,
                       "driver: something still holds \\Device\\WinNotify; "
                       "close any handle before retrying, or reboot");
            else if (rep.stage == SP_ST_UNLOAD_STUCK)
                sp_log(SP_LOG_WARN,
                       "driver: the unload call returned but \\Driver\\%s is "
                       "still named; reboot before launching the game",
                       g_wn_service);
        }
    }
    if (rtc_started) {
        if (!(sp_chan_unload(g_rtc_service, &rep, 3000) &&
              rep.stage == SP_ST_UNLOAD_OK))
            sp_log(SP_LOG_WARN,
                   "driver: RTCore64 did not unload through the channel; "
                   "falling back to the SCM");
    }

    /* --- leave no service or file behind ------------------------------ */
    svc_repoint(g_drv_service);
    svc_delete_only(g_drv_service);
    delete_or_schedule(staged_ours);
    ok = 1;

fail:
    pskd_close();
    wn_close();
    rtc_close();
    if (pskd_started) {
        svc_stop_delete(g_pskd_service);
        remove_staged(staged_pskd);
    }
    if (swn_started) {
        svc_stop_delete(g_wn_service);
        remove_staged(staged_swn);
    }
    if (rtc_started) {
        svc_stop_delete(g_rtc_service);
        remove_staged(staged_rtc);
    }
    if (!ok) {
        /* If the image did start but the channel is stale, the service key is
         * still registered.  Repoint it at a signed system driver before
         * deleting it so the registry never names the unsigned staging file,
         * then remove the file. */
        svc_repoint(g_drv_service);
        svc_delete_only(g_drv_service);
        delete_or_schedule(staged_ours);
        remove_staged(staged_pskd);
        remove_staged(staged_swn);
        remove_staged(staged_rtc);
    }
    /* Ground truth for the message above: the vehicle must be gone from the
     * module list, not merely reported unloaded.  The kernel can only remove
     * the \Driver name here; if a reference kept the image mapped, the game
     * still sees the module and refuses to start. */
    if (ok) {
        char rv[64];
        if (sp_resident_vehicle(rv, sizeof rv))
            sp_log(SP_LOG_WARN,
                   "driver: %s is still mapped after the unload; reboot before "
                   "launching the game", rv);
    }
    return ok;
}
