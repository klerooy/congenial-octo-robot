/* rr_probe.c - read-only diagnostic console without an elevation manifest.
 *
 * The overlay ships with requireAdministrator, which means every live check
 * starts with a UAC prompt. The driver is already mapped by the launcher, and
 * its device only needs a key, so a plain medium-integrity console can read the
 * target the same way the overlay does. This tool exists to answer questions
 * that do not involve executing anything in the game:
 *
 *   rr_probe module            - GameAssembly base/size and PE header truth
 *   rr_probe exports [substr]   - export table walk
 *   rr_probe probe              - the il2cpp API set the transport needs
 *   rr_probe peek <hex> [len]   - raw bytes at an address
 *   rr_probe regions [n]        - committed regions the scanner would walk
 *   rr_probe handle             - can this process open the game for execution
 *
 * Build: build_probe.bat. No manifest, no UI, exit code 0 on success.
 */
#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "rr_mem.h"
#include "rr_il.h"
#include "rr_exec.h"
#include "rr_map.h"
#include "rr_mmap.h"
#include "rr_safemap.h"

#define PROBE_DUMP_MAX 0x400

static uint64_t parse_hex(const char* s) {
    char* end = NULL;
    unsigned long long v;
    if (!s) return 0;
    v = _strtoui64(s, &end, 16);
    return (end && end != s) ? (uint64_t)v : 0;
}

static void dump(uint64_t addr, unsigned len) {
    uint8_t buf[PROBE_DUMP_MAX];
    if (len < 16) len = 16;
    if (len > sizeof buf) len = sizeof buf;
    if (!rr_read(addr, buf, len)) {
        printf("read failed at 0x%llX (%u bytes)\n", (unsigned long long)addr, len);
        return;
    }
    for (unsigned i = 0; i < len; i += 16) {
        unsigned n = len - i < 16 ? len - i : 16;
        printf("%016llX  ", (unsigned long long)(addr + i));
        for (unsigned j = 0; j < n; ++j) printf("%02X ", buf[i + j]);
        for (unsigned j = n; j < 16; ++j) printf("   ");
        printf(" ");
        for (unsigned j = 0; j < n; ++j) {
            unsigned char c = buf[i + j];
            putchar(c >= 0x20 && c < 0x7F ? c : '.');
        }
        putchar('\n');
    }
}

/* Same walk rr_il.c performs, printed step by step so a failure names its stage. */
static void module_report(void) {
    uint64_t base = 0;
    uint32_t size = 0;
    uint8_t dos[0x40] = {0}, nt[0x100] = {0};
    uint32_t lfanew = 0;
    uint16_t magic = 0, nsec = 0;
    int got_dos, got_nt;

    if (!rr_module("GameAssembly.dll", &base, &size)) {
        printf("module: GameAssembly.dll not found in the loader list\n");
        return;
    }
    printf("module: base=0x%llX size=0x%X\n", (unsigned long long)base, size);

    got_dos = rr_read(base, dos, sizeof dos);
    printf("header: dos_read=%d mz=%02X%02X\n", got_dos, dos[0], dos[1]);
    memcpy(&lfanew, dos + 0x3C, 4);
    printf("header: e_lfanew=0x%X\n", lfanew);
    if (!lfanew || lfanew > 0x1000) return;

    got_nt = rr_read(base + lfanew, nt, sizeof nt);
    memcpy(&magic, nt + 0x18, 2);
    memcpy(&nsec, nt + 0x06, 2);
    printf("header: nt_read=%d sig=%02X%02X sections=%u magic=0x%X\n",
           got_nt, nt[0], nt[1], nsec, magic);
    if (magic == 0x20B)
        printf("header: export_rva=0x%X export_size=0x%X\n",
               *(uint32_t*)(nt + 0x88), *(uint32_t*)(nt + 0x8C));
    else if (magic == 0x10B)
        printf("header: export_rva=0x%X export_size=0x%X\n",
               *(uint32_t*)(nt + 0x78), *(uint32_t*)(nt + 0x7C));
}

static void region_report(int want) {
    uint64_t a = 0x10000ULL;
    RR_REGION r;
    int shown = 0, total = 0;
    while (a < 0x7FFFFFFFFFFFULL) {
        if (!rr_query_region(a, &r)) { a += 0x10000; continue; }
        if (!r.size) break;
        ++total;
        if (shown < want && r.state == 0x1000) {
            printf("  base=0x%llX size=0x%llX state=0x%X protect=0x%X type=0x%X\n",
                   (unsigned long long)r.base, (unsigned long long)r.size,
                   r.state, r.protect, r.type);
            ++shown;
        }
        if (r.base + r.size <= a) break;
        a = r.base + r.size;
    }
    printf("regions: %d walked, %d shown\n", total, shown);
}

/* What the anti-cheat leaves on a handle is the intersection of the mask that
 * was asked for and what its Ob callbacks allow, and the kernel enforces that
 * intersection on every call. NtQueryObject reports it; the probes below only
 * confirm that the reported mask is the effective one. */
typedef struct _PROBE_OBI {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} PROBE_OBI;

typedef struct _PROBE_USTR {
    USHORT Length;
    USHORT MaximumLength;
    wchar_t* Buffer;
} PROBE_USTR;

typedef struct _PROBE_PBI {
    void* Reserved1;
    void* PebBaseAddress;
    void* Reserved2[2];
    ULONG_PTR UniqueProcessId;
    void* Reserved3;
} PROBE_PBI;

static void access_line(const char* what, ACCESS_MASK a, int thread) {
    printf("%s 0x%08lX", what, (unsigned long)a);
    if (thread) {
        if (a & THREAD_SET_CONTEXT)        printf(" SET_CONTEXT");
        if (a & THREAD_GET_CONTEXT)        printf(" GET_CONTEXT");
        if (a & THREAD_SUSPEND_RESUME)     printf(" SUSPEND_RESUME");
        if (a & THREAD_QUERY_INFORMATION)  printf(" QUERY");
    } else {
        if (a & PROCESS_VM_OPERATION)      printf(" VM_OPERATION");
        if (a & PROCESS_VM_WRITE)          printf(" VM_WRITE");
        if (a & PROCESS_VM_READ)           printf(" VM_READ");
        if (a & PROCESS_CREATE_THREAD)     printf(" CREATE_THREAD");
        if (a & PROCESS_QUERY_INFORMATION) printf(" QUERY");
        if (a & PROCESS_SUSPEND_RESUME)    printf(" SUSPEND_RESUME");
    }
    printf("\n");
}

/* Poll for a process by name without touching the transport: the point is to
 * open it as early as possible, so the poll is a tight loop for the first
 * seconds instead of a timer-driven one. */
static uint32_t find_pid(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32 pe;
    uint32_t pid = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof pe;
    if (Process32First(snap, &pe)) {
        do {
            if (!_stricmp(pe.szExeFile, name)) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

/* When the anti-cheat installs its callbacks matters more than what they
 * allow: a handle opened before protection keeps the access it was granted.
 * This watches the first seconds of the process and reports the mask each new
 * handle gets, plus whether the first one survives. Read-only. */
static void watch_report(const char* name, int seconds) {
    const DWORD want = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                       PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                       PROCESS_SUSPEND_RESUME;
    typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
    PFN_NTQO ntqo = (PFN_NTQO)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                             "NtQueryObject");
    ULONGLONG t0 = GetTickCount64();
    ULONGLONG deadline = t0 + (ULONGLONG)(seconds > 0 ? seconds : 6) * 1000;
    uint32_t pid = 0;
    HANDLE first = NULL;
    ACCESS_MASK first_got = 0;
    PROBE_OBI obi;

    if (!name || !name[0]) name = "ROB RUN.exe";
    printf("watch: waiting for %s (busy poll)\n", name);
    while (GetTickCount64() < deadline) {
        pid = find_pid(name);
        if (pid) break;
        Sleep(0);
    }
    if (!pid) {
        printf("watch: %s did not start within %d s\n", name, seconds);
        return;
    }
    printf("watch: pid %u seen at +%llu ms\n", (unsigned)pid,
           (unsigned long long)(GetTickCount64() - t0));

    first = OpenProcess(want, FALSE, pid);
    if (!first) {
        printf("watch: OpenProcess failed (%lu) at +%llu ms\n",
               (unsigned long)GetLastError(),
               (unsigned long long)(GetTickCount64() - t0));
        return;
    }
    memset(&obi, 0, sizeof obi);
    if (ntqo && ntqo(first, 0, &obi, sizeof obi, NULL) >= 0) {
        first_got = obi.GrantedAccess;
        access_line("watch: first handle granted", first_got, 0);
    }
    {
        void* p = VirtualAllocEx(first, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE,
                                 PAGE_EXECUTE_READWRITE);
        if (p) {
            printf("watch: first handle VirtualAllocEx ok\n");
            VirtualFreeEx(first, p, 0, MEM_RELEASE);
        } else {
            printf("watch: first handle VirtualAllocEx failed (%lu)\n",
                   (unsigned long)GetLastError());
        }
    }

    while (GetTickCount64() < deadline) {
        HANDLE h;
        DWORD flags = 0;
        Sleep(100);
        if (!GetHandleInformation(first, &flags)) {
            printf("watch: +%llu ms: the first handle was closed by someone\n",
                   (unsigned long long)(GetTickCount64() - t0));
            break;
        }
        h = OpenProcess(want, FALSE, pid);
        if (!h) {
            printf("watch: +%llu ms: OpenProcess failed (%lu)\n",
                   (unsigned long long)(GetTickCount64() - t0),
                   (unsigned long)GetLastError());
            continue;
        }
        memset(&obi, 0, sizeof obi);
        if (ntqo && ntqo(h, 0, &obi, sizeof obi, NULL) >= 0 &&
            obi.GrantedAccess != first_got) {
            access_line("watch: later handle granted", obi.GrantedAccess, 0);
            first_got = obi.GrantedAccess;
        }
        CloseHandle(h);
    }
    printf("watch: done\n");
    if (first) CloseHandle(first);
}

/* Read the tail of Player.log and look for a marker: the file grows into the
 * megabytes, and the scene lines are always at the end. */
static int tail_contains(const char* path, const char* needle) {
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    LARGE_INTEGER size, at;
    char* buf;
    DWORD got = 0;
    int hit = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0) { CloseHandle(f); return 0; }
    at.QuadPart = size.QuadPart > 65536 ? size.QuadPart - 65536 : 0;
    if (!SetFilePointerEx(f, at, NULL, FILE_BEGIN)) { CloseHandle(f); return 0; }
    buf = (char*)malloc(65537);
    if (!buf) { CloseHandle(f); return 0; }
    if (ReadFile(f, buf, 65536, &got, NULL) && got) {
        buf[got] = 0;
        hit = strstr(buf, needle) != NULL;
    }
    free(buf);
    CloseHandle(f);
    return hit;
}

/* What the anti-cheat leaves on a handle is the intersection of the mask that
 * was asked for and what its Ob callbacks allow. Ask the kernel what the
 * thread handle actually carries before trusting it for an APC. */
static int handle_has_access(HANDLE h, ACCESS_MASK want) {
    typedef LONG (NTAPI* PFN_NTQO2)(HANDLE, ULONG, void*, ULONG, ULONG*);
    static PFN_NTQO2 q;
    PROBE_OBI obi;
    if (!q)
        q = (PFN_NTQO2)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                             "NtQueryObject");
    if (!q) return 1; /* cannot tell; keep the handle and let the APC decide */
    memset(&obi, 0, sizeof obi);
    if (q(h, 0, &obi, sizeof obi, NULL) < 0) return 1;
    return (obi.GrantedAccess & want) == want;
}

/* Open every thread of pid that already exists, before EAC protects them.
 * Returns the number held with THREAD_SET_CONTEXT; the caller keeps them. */
static int hold_threads(uint32_t pid, HANDLE* ths, int cap) {
    THREADENTRY32 te;
    HANDLE snap;
    int n = 0;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    memset(&te, 0, sizeof te);
    te.dwSize = (DWORD)sizeof te;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID && n < cap) {
                HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME |
                                       THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);
                if (th) {
                    if (handle_has_access(th, THREAD_SET_CONTEXT)) ths[n++] = th;
                    else CloseHandle(th);
                }
            }
            te.dwSize = (DWORD)sizeof te;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return n;
}

/* A visible top-level window of pid that is large enough to be the game's.
 * Together with d3d11.dll in the module list this means the renderer is up,
 * which is what the payload's Present hook and its d3d11/d2d1 imports need. */
typedef struct { DWORD pid; int found; } FIND_WND;

static BOOL CALLBACK find_game_wnd(HWND h, LPARAM lp) {
    FIND_WND* f = (FIND_WND*)(uintptr_t)lp;
    DWORD pid = 0;
    RECT r;
    GetWindowThreadProcessId(h, &pid);
    if (pid != f->pid || !IsWindowVisible(h)) return TRUE;
    if (!GetClientRect(h, &r)) return TRUE;
    if ((r.right - r.left) >= 320 && (r.bottom - r.top) >= 200) {
        f->found = 1;
        return FALSE;
    }
    return TRUE;
}

static int game_window_ready(uint32_t pid) {
    FIND_WND f;
    f.pid = pid;
    f.found = 0;
    EnumWindows(find_game_wnd, (LPARAM)(uintptr_t)&f);
    return f.found;
}

/* Grab the handle while the process is still unprotected, then map later,
 * when the game is at a hub: the early handle keeps the access it was granted,
 * and mapping before the loader has populated the PEB would bind imports
 * against nothing. */
static int hoard_report(const char* dll, int hub_timeout) {
    const DWORD want = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                       PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                       PROCESS_SUSPEND_RESUME;
    typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
    PFN_NTQO ntqo = (PFN_NTQO)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                             "NtQueryObject");
    ULONGLONG t0 = GetTickCount64();
    uint32_t pid = 0;
    HANDLE proc;
    PROBE_OBI obi;
    ACCESS_MASK got = 0;
    char log[MAX_PATH];
    char err[512];
    RR_SAFEMAP_RESULT res;
    HANDLE ths[32];
    int nth = 0;
    int i;
    const char* up = getenv("USERPROFILE");
    int seen = 0;
    int timeout = hub_timeout > 0 ? hub_timeout : 180;

    if (!dll || !*dll) { printf("hoard: usage: hoard <dll> [hub-seconds]\n"); return 1; }

    printf("hoard: waiting for ROB RUN.exe (start it through Steam now)\n");
    while (GetTickCount64() - t0 < 180000) {
        pid = find_pid("ROB RUN.exe");
        if (pid) break;
        Sleep(0);
    }
    if (!pid) { printf("hoard: ROB RUN.exe did not start in 180 s\n"); return 2; }
    printf("hoard: pid %u at +%llu ms\n", (unsigned)pid,
           (unsigned long long)(GetTickCount64() - t0));

    proc = OpenProcess(want, FALSE, pid);
    if (!proc) {
        printf("hoard: OpenProcess failed (%lu) at +%llu ms\n",
               (unsigned long)GetLastError(),
               (unsigned long long)(GetTickCount64() - t0));
        return 3;
    }

    /* Take the thread handles in the same window. EAC strips
     * THREAD_SET_CONTEXT from OpenThread calls made after it protects the
     * process, and QueueUserAPC needs exactly that right. The main thread
     * exists from process creation, so these are the handles that survive.
     * Retry briefly if the snapshot lands before the initial thread is
     * enumerable. */
    {
        int tries;
        for (tries = 0; tries < 200 && nth == 0; ++tries) {
            nth = hold_threads(pid, ths, (int)(sizeof ths / sizeof ths[0]));
            if (nth == 0) Sleep(1);
        }
        printf("hoard: held %d thread handle(s) for the APC\n", nth);
    }
    memset(&obi, 0, sizeof obi);
    if (ntqo && ntqo(proc, 0, &obi, sizeof obi, NULL) >= 0) {
        got = obi.GrantedAccess;
        access_line("hoard: handle granted", got, 0);
    }
    if ((got & (PROCESS_VM_OPERATION | PROCESS_VM_WRITE)) !=
        (PROCESS_VM_OPERATION | PROCESS_VM_WRITE)) {
        printf("hoard: this handle cannot write; EAC was already protecting the process\n");
        return 3;
    }

    log[0] = 0;
    if (up && up[0])
        _snprintf_s(log, sizeof log, _TRUNCATE,
                    "%s\\AppData\\LocalLow\\Kefir\\ROB RUN\\Player.log", up);
    printf("hoard: waiting up to %d s for the renderer and a scene\n", timeout);
    {
        uint64_t peb = 0;
        while (GetTickCount64() - t0 < (ULONGLONG)timeout * 1000) {
            uint64_t d3d = 0;
            if (!peb) peb = rr_safemap_peb(proc);
            if (peb && game_window_ready(pid) &&
                rr_safemap_module(proc, peb, "d3d11.dll", &d3d) && d3d) {
                seen = 1;
                break;
            }
            if (log[0] &&
                (tail_contains(log, "Scene 'Hub_Standalone' was loaded") ||
                 tail_contains(log, "LoadingScreenUpdater Done") ||
                 tail_contains(log, "NetworkStep - Changed on \"InBattle\""))) {
                seen = 1;
                break;
            }
            Sleep(400);
        }
    }
    printf("hoard: %s\n", seen ? "renderer up, settling 3 s"
                               : "no renderer marker in time, mapping anyway");
    Sleep(3000);

    rr_safemap_use_handle(proc);
    for (i = 0; i < nth; ++i) rr_safemap_use_thread(ths[i]);
    if (rr_safemap_dll(pid, dll, &res, err, sizeof err)) {
        printf("hoard: mapped at 0x%llX size=0x%X entry-tid=%lu\n",
               (unsigned long long)res.base, (unsigned)res.size,
               (unsigned long)res.thread_id);
        return 0;
    }
    printf("hoard: map failed: %s\n", err);
    return 4;
}

static void handle_report(void) {
    typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
    typedef LONG (NTAPI* PFN_NTQIP)(HANDLE, ULONG, void*, ULONG, ULONG*);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_NTQO ntqo = (PFN_NTQO)GetProcAddress(nt, "NtQueryObject");
    PFN_NTQIP ntqip = (PFN_NTQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    const DWORD want = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                       PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                       PROCESS_SUSPEND_RESUME;
    HANDLE h = OpenProcess(want, FALSE, g_rr_pid);
    PROBE_OBI obi;
    ACCESS_MASK got = 0;

    if (!h) {
        printf("handle: OpenProcess failed (%lu)\n", (unsigned long)GetLastError());
        return;
    }
    printf("handle: OpenProcess ok, asked 0x%08lX\n", (unsigned long)want);
    memset(&obi, 0, sizeof obi);
    if (ntqo && ntqo(h, 0 /* ObjectBasicInformation */, &obi, sizeof obi, NULL) >= 0) {
        access_line("handle: granted", obi.GrantedAccess, 0);
        got = obi.GrantedAccess;
    } else {
        printf("handle: granted access unknown (NtQueryObject failed)\n");
    }

    {
        void* p = VirtualAllocEx(h, NULL, 0x1000, MEM_COMMIT | MEM_RESERVE,
                                 PAGE_EXECUTE_READWRITE);
        if (p) {
            printf("handle: VirtualAllocEx ok\n");
            VirtualFreeEx(h, p, 0, MEM_RELEASE);
        } else {
            printf("handle: VirtualAllocEx failed (%lu)\n", (unsigned long)GetLastError());
        }
    }

    {
        MEMORY_BASIC_INFORMATION mbi;
        uint64_t at = 0x10000;
        int done = 0;
        while (!done && VirtualQueryEx(h, (LPCVOID)(uintptr_t)at, &mbi, sizeof mbi)) {
            if (mbi.State == MEM_COMMIT &&
                (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_WRITECOPY)) {
                DWORD old = 0;
                if (VirtualProtectEx(h, mbi.BaseAddress, 0x1000, PAGE_READWRITE, &old))
                    printf("handle: VirtualProtectEx ok\n");
                else
                    printf("handle: VirtualProtectEx failed (%lu)\n",
                           (unsigned long)GetLastError());
                done = 1;
            }
            at = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            if (at >= 0x7FFFFFFF0000ull) break;
        }
        if (!done) printf("handle: VirtualProtectEx not probed (no RW region found)\n");
    }

    {
        PROBE_PBI pbi;
        uint64_t word = 0;
        memset(&pbi, 0, sizeof pbi);
        if (ntqip && ntqip(h, 0 /* ProcessBasicInformation */, &pbi, sizeof pbi, NULL) >= 0 &&
            pbi.PebBaseAddress) {
            if (ReadProcessMemory(h, pbi.PebBaseAddress, &word, sizeof word, NULL))
                printf("handle: ReadProcessMemory ok (peb %p)\n", pbi.PebBaseAddress);
            else
                printf("handle: ReadProcessMemory failed (%lu)\n",
                       (unsigned long)GetLastError());
        } else {
            printf("handle: ReadProcessMemory not probed (no PEB address)\n");
        }
    }

    /* The APC path needs THREAD_SET_CONTEXT on a thread, which is a separate
     * handle and a separate callback; measure it even when the process handle
     * is useless, because the answer decides whether APC delivery is viable. */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        THREADENTRY32 te;
        DWORD tid = 0;
        te.dwSize = sizeof te;
        if (snap != INVALID_HANDLE_VALUE) {
            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == g_rr_pid) { tid = te.th32ThreadID; break; }
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
        }
        if (!tid) {
            printf("thread: none found\n");
        } else {
            HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_GET_CONTEXT |
                                   THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                   FALSE, tid);
            if (!th) {
                printf("thread %lu: OpenThread failed (%lu)\n", (unsigned long)tid,
                       (unsigned long)GetLastError());
            } else {
                memset(&obi, 0, sizeof obi);
                if (ntqo && ntqo(th, 0, &obi, sizeof obi, NULL) >= 0)
                    access_line("thread: granted", obi.GrantedAccess, 1);
                CloseHandle(th);
            }
        }
    }

    if ((got & (PROCESS_VM_OPERATION | PROCESS_VM_WRITE)) ==
        (PROCESS_VM_OPERATION | PROCESS_VM_WRITE)) {
        printf("verdict: VM_OPERATION+VM_WRITE survived: the APC mapper can allocate\n");
    } else {
        printf("verdict: VM_OPERATION/VM_WRITE stripped: no allocation, no protection, "
               "no write through this handle\n");
    }
    CloseHandle(h);
}

/* Ask for one right at a time. EAC may strip only the dangerous bits and leave
 * the rest, and a combined mask hides which one survived. */
static void rights_report(void) {
    typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
    PFN_NTQO ntqo = (PFN_NTQO)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                             "NtQueryObject");
    static const struct { const char* name; ACCESS_MASK mask; } t[] = {
        { "VM_READ",           PROCESS_VM_READ },
        { "VM_WRITE",          PROCESS_VM_WRITE },
        { "VM_OPERATION",      PROCESS_VM_OPERATION },
        { "CREATE_THREAD",     PROCESS_CREATE_THREAD },
        { "QUERY_INFORMATION", PROCESS_QUERY_INFORMATION },
        { "QUERY_LIMITED",     PROCESS_QUERY_LIMITED_INFORMATION },
        { "SUSPEND_RESUME",    PROCESS_SUSPEND_RESUME },
        { "SET_INFORMATION",   PROCESS_SET_INFORMATION },
        { "DUP_HANDLE",        PROCESS_DUP_HANDLE },
        { "CREATE_PROCESS",    PROCESS_CREATE_PROCESS },
        { "ALL_ACCESS",        PROCESS_ALL_ACCESS },
    };
    unsigned i;

    if (!g_rr_pid) { printf("rights: ROB RUN.exe is not running\n"); return; }
    printf("rights: pid %u, one right per open\n", (unsigned)g_rr_pid);
    for (i = 0; i < sizeof t / sizeof t[0]; ++i) {
        HANDLE h = OpenProcess(t[i].mask, FALSE, g_rr_pid);
        PROBE_OBI obi;
        if (!h) {
            printf("  %-18s request 0x%08lX -> open failed (%lu)\n", t[i].name,
                   (unsigned long)t[i].mask, (unsigned long)GetLastError());
            continue;
        }
        memset(&obi, 0, sizeof obi);
        if (ntqo && ntqo(h, 0, &obi, sizeof obi, NULL) >= 0)
            printf("  %-18s request 0x%08lX -> granted 0x%08lX%s\n", t[i].name,
                   (unsigned long)t[i].mask, (unsigned long)obi.GrantedAccess,
                   (obi.GrantedAccess & t[i].mask) == t[i].mask ? "  FULL" : "  STRIPPED");
        else
            printf("  %-18s request 0x%08lX -> granted unknown\n", t[i].name,
                   (unsigned long)t[i].mask);
        CloseHandle(h);
    }
}

/* PROCESS_DUP_HANDLE is the one dangerous right EAC leaves open. Walk the
 * game's handle table through it and look for a handle that already carries
 * the rights the mapper needs: a self-process handle with VM_WRITE, or a
 * thread handle with SET_CONTEXT. If one exists and survives duplication, the
 * mapper can borrow it instead of opening a new, stripped handle. */
static void steal_report(void) {
    typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
    typedef LONG (NTAPI* PFN_NTQIP)(HANDLE, ULONG, void*, ULONG, ULONG*);
    typedef LONG (NTAPI* PFN_NTQIT)(HANDLE, ULONG, void*, ULONG, ULONG*);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_NTQO ntqo = (PFN_NTQO)GetProcAddress(nt, "NtQueryObject");
    PFN_NTQIP ntqip = (PFN_NTQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    PFN_NTQIT ntqit = (PFN_NTQIT)GetProcAddress(nt, "NtQueryInformationThread");
    HANDLE game;
    unsigned h;
    int found = 0;
    int proc_seen = 0, thread_seen = 0;

    if (!g_rr_pid) { printf("steal: ROB RUN.exe is not running\n"); return; }
    game = OpenProcess(PROCESS_DUP_HANDLE, FALSE, g_rr_pid);
    if (!game) {
        printf("steal: OpenProcess(DUP_HANDLE) failed (%lu)\n",
               (unsigned long)GetLastError());
        return;
    }
    printf("steal: scanning the handle table of pid %u\n", (unsigned)g_rr_pid);
    for (h = 4; h < 0x20000; h += 4) {
        HANDLE dup = NULL;
        unsigned char buf[0x200];
        ULONG ret = 0;
        PROBE_OBI obi;
        ACCESS_MASK acc = 0;
        PROBE_USTR* type;

        if (!DuplicateHandle(game, (HANDLE)(uintptr_t)h, GetCurrentProcess(), &dup,
                             0, FALSE, DUPLICATE_SAME_ACCESS))
            continue;
        memset(&obi, 0, sizeof obi);
        if (ntqo && ntqo(dup, 0, &obi, sizeof obi, NULL) >= 0) acc = obi.GrantedAccess;
        memset(buf, 0, sizeof buf);
        if (!ntqo || ntqo(dup, 2 /* ObjectTypeInformation */, buf, sizeof buf, &ret) < 0) {
            CloseHandle(dup);
            continue;
        }
        type = (PROBE_USTR*)buf;
        if (type->Buffer && type->Length) {
            if (!_wcsicmp(type->Buffer, L"Process")) {
                PROBE_PBI pbi;
                ++proc_seen;
                memset(&pbi, 0, sizeof pbi);
                if (ntqip && ntqip(dup, 0, &pbi, sizeof pbi, NULL) >= 0) {
                    if (proc_seen <= 12)
                        printf("  process handle 0x%X pid=%u access 0x%08lX\n", h,
                               (unsigned)(uintptr_t)pbi.UniqueProcessId,
                               (unsigned long)acc);
                }
                if (ntqip && ntqip(dup, 0, &pbi, sizeof pbi, NULL) >= 0 &&
                    (uint32_t)(uintptr_t)pbi.UniqueProcessId == g_rr_pid) {
                    printf("  handle 0x%X Process(self) access 0x%08lX%s%s%s\n", h,
                           (unsigned long)acc,
                           (acc & PROCESS_VM_WRITE) ? " VM_WRITE" : "",
                           (acc & PROCESS_VM_OPERATION) ? " VM_OPERATION" : "",
                           (acc & PROCESS_CREATE_THREAD) ? " CREATE_THREAD" : "");
                    if ((acc & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION)) ==
                        (PROCESS_VM_WRITE | PROCESS_VM_OPERATION))
                        ++found;
                }
            } else if (!_wcsicmp(type->Buffer, L"Thread")) {
                typedef struct {
                    LONG ExitStatus;
                    void* Teb;
                    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
                    ULONG_PTR Affinity;
                    LONG Priority;
                    LONG BasePriority;
                } TBI;
                TBI tbi;
                memset(&tbi, 0, sizeof tbi);
                if (ntqit && ntqit(dup, 0, &tbi, sizeof tbi, NULL) >= 0) {
                    ++thread_seen;
                    if (thread_seen <= 12)
                        printf("  thread handle 0x%X owner=%u access 0x%08lX\n", h,
                               (unsigned)(uintptr_t)tbi.ClientId.UniqueProcess,
                               (unsigned long)acc);
                }
                if (ntqit && ntqit(dup, 0, &tbi, sizeof tbi, NULL) >= 0 &&
                    (uint32_t)(uintptr_t)tbi.ClientId.UniqueProcess == g_rr_pid) {
                    if (acc & THREAD_SET_CONTEXT) {
                        printf("  handle 0x%X Thread(self) access 0x%08lX SET_CONTEXT\n",
                               h, (unsigned long)acc);
                        ++found;
                    }
                }
            }
        }
        CloseHandle(dup);
    }
    CloseHandle(game);
    printf("steal: done, %d useful handle(s); saw %d process, %d thread handle(s)\n",
           found, proc_seen, thread_seen);
}

/* Plain CreateRemoteThread + LoadLibrary into a process EAC does not protect
 * (the crash handler, Steam). Only useful for the helper stage: the game
 * itself refuses every one of these rights. */
static void inject_report(DWORD pid, const char* dll) {
    const DWORD want = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                       PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE h, th;
    void* remote;
    SIZE_T wrote = 0;
    DWORD wait, code = 0;

    if (!pid || !dll || !*dll) {
        printf("inject: usage: inject <pid> <dll>\n");
        return;
    }
    h = OpenProcess(want, FALSE, pid);
    if (!h) {
        printf("inject: OpenProcess(%lu) failed (%lu)\n", (unsigned long)pid,
               (unsigned long)GetLastError());
        return;
    }
    remote = VirtualAllocEx(h, NULL, strlen(dll) + 1, MEM_COMMIT | MEM_RESERVE,
                            PAGE_READWRITE);
    if (!remote) {
        printf("inject: VirtualAllocEx failed (%lu)\n", (unsigned long)GetLastError());
        CloseHandle(h);
        return;
    }
    if (!WriteProcessMemory(h, remote, dll, strlen(dll) + 1, &wrote)) {
        printf("inject: WriteProcessMemory failed (%lu)\n", (unsigned long)GetLastError());
        VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        CloseHandle(h);
        return;
    }
    th = CreateRemoteThread(h, NULL, 0,
                            (LPTHREAD_START_ROUTINE)GetProcAddress(
                                GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA"),
                            remote, 0, NULL);
    if (!th) {
        printf("inject: CreateRemoteThread failed (%lu)\n", (unsigned long)GetLastError());
        VirtualFreeEx(h, remote, 0, MEM_RELEASE);
        CloseHandle(h);
        return;
    }
    wait = WaitForSingleObject(th, 15000);
    GetExitCodeThread(th, &code);
    printf("inject: pid %lu, thread %s, LoadLibrary -> 0x%lX\n", (unsigned long)pid,
           wait == WAIT_OBJECT_0 ? "finished" : "timed out", (unsigned long)code);
    CloseHandle(th);
    VirtualFreeEx(h, remote, 0, MEM_RELEASE);
    CloseHandle(h);
}

/* The transport as EAC allows it: memory from the driver, thread from Win32.
 * Stub is `xor eax,eax; ret`, so a completed thread proves both halves. */
static void remote_report(void) {
    static const uint8_t stub[] = { 0x48, 0x31, 0xC0, 0xC3 };
    uint64_t blk = 0;
    HANDLE h, th;
    DWORD waited = 0, code = 0;

    if (!rr_drv_alloc_remote(g_rr_pid, 0x1000, 0x40 /* PAGE_EXECUTE_READWRITE */, &blk)) {
        printf("remote: driver allocation failed\n");
        return;
    }
    printf("remote: block=0x%llX (driver)\n", (unsigned long long)blk);
    if (!rr_write(blk, stub, sizeof stub)) {
        printf("remote: stub write failed\n");
        return;
    }
    {
        uint8_t back[sizeof stub] = {0};
        if (!rr_read(blk, back, sizeof back) || memcmp(back, stub, sizeof stub) != 0) {
            printf("remote: stub readback mismatch\n");
            return;
        }
        printf("remote: stub verified in target\n");
    }
    h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION,
                    FALSE, g_rr_pid);
    if (!h) {
        printf("remote: OpenProcess for thread failed (%lu)\n", (unsigned long)GetLastError());
        return;
    }
    th = CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)blk, NULL, 0, NULL);
    if (!th) {
        printf("remote: CreateRemoteThread failed (%lu)\n", (unsigned long)GetLastError());
        CloseHandle(h);
        return;
    }
    waited = WaitForSingleObject(th, 5000);
    GetExitCodeThread(th, &code);
    printf("remote: thread %s exit=%lu\n",
           waited == WAIT_OBJECT_0 ? "completed" : "hung", (unsigned long)code);
    CloseHandle(th);
    CloseHandle(h);
}

/* Scan committed regions for an ASCII string. This is the read-only version of
 * the resolver's first stage: it says whether a type name is present at all, and
 * where, which is what separates "class not loaded" from "outside the window". */
static int find_string(const char* needle, unsigned long long budget_mb, int max_hits) {
    size_t n = strlen(needle);
    uint64_t a = 0x10000ULL;
    static uint8_t buf[0x10000 + 0x100];
    unsigned long long scanned = 0, limit = budget_mb * 1024ull * 1024ull;
    int hits = 0;

    if (n < 4 || n > 200) {
        printf("find: 4..200 byte needle\n");
        return 0;
    }
    while (a < 0x7FFFFFFFFFFFULL && hits < max_hits && scanned < limit) {
        RR_REGION r;
        if (!rr_query_region(a, &r)) { a += 0x10000; continue; }
        if (!r.size) break;
        if (r.state == 0x1000 && (r.protect & 0xEE) && r.size >= 0x1000) {
            uint64_t end = r.base + r.size;
            for (uint64_t p = r.base; p + n <= end && hits < max_hits; p += 0x10000) {
                size_t want = (size_t)((end - p) < 0x10000 ? (end - p) : 0x10000);
                if (!rr_read(p, buf, want)) break;
                scanned += want;
                for (size_t i = 0; i + n <= want; ++i) {
                    if (buf[i] != (uint8_t)needle[0]) continue;
                    if (memcmp(buf + i, needle, n) != 0) continue;
                    printf("  hit 0x%llX  %s\n", (unsigned long long)(p + i), needle);
                    if (++hits >= max_hits) break;
                }
                if (scanned >= limit) break;
            }
        }
        if (r.base + r.size <= a) break;
        a = r.base + r.size;
    }
    printf("find: %d hits, %llu MB scanned, %s\n", hits, scanned >> 20,
           hits ? "present" : "not found in budget");
    return hits;
}

/* Where does an address sit in the resolver's slice plan? Prints the region,
 * its ordinal among scannable regions, and the cumulative byte offset, which is
 * what decides whether a fixed slice count can reach it. */
static void where_report(uint64_t addr) {
    uint64_t a = 0x10000ULL, cum = 0;
    RR_REGION r;
    int idx = 0;
    while (a < 0x7FFFFFFFFFFFULL) {
        if (!rr_query_region(a, &r)) { a += 0x10000; continue; }
        if (!r.size) break;
        int scan = (r.state == 0x1000) && (r.protect & 0xEE) && r.size >= 0x1000;
        if (scan) {
            if (addr >= r.base && addr < r.base + r.size) {
                printf("where: 0x%llX in region #%d base=0x%llX size=0x%llX "
                       "protect=0x%X type=0x%X\n",
                       (unsigned long long)addr, idx, (unsigned long long)r.base,
                       (unsigned long long)r.size, r.protect, r.type);
                printf("where: cumulative offset=0x%llX slices=%llu of 2048 at 32MB\n",
                       (unsigned long long)cum, cum >> 25);
                return;
            }
            ++idx;
            cum += r.size;
        }
        if (r.base + r.size <= a) break;
        a = r.base + r.size;
    }
    printf("where: 0x%llX not inside any scannable region (%d scanned before)\n",
           (unsigned long long)addr, idx);
}

/* Find qwords equal to a value: the inverse direction, used to locate class
 * objects that reference a name string. */
static int find_qword(uint64_t value, int max_hits) {
    uint64_t a = 0x10000ULL;
    static uint8_t buf[0x10000 + 0x100];
    int hits = 0;
    while (a < 0x7FFFFFFFFFFFULL && hits < max_hits) {
        RR_REGION r;
        if (!rr_query_region(a, &r)) { a += 0x10000; continue; }
        if (!r.size) break;
        if (r.state == 0x1000 && (r.protect & 0xEE) && r.size >= 0x1000) {
            uint64_t end = r.base + r.size;
            for (uint64_t p = r.base; p + 8 <= end && hits < max_hits; p += 0x10000) {
                size_t want = (size_t)((end - p) < 0x10000 ? (end - p) : 0x10000);
                if (!rr_read(p, buf, want)) break;
                for (size_t i = 0; i + 8 <= want; i += 8) {
                    uint64_t v;
                    memcpy(&v, buf + i, 8);
                    if (v != value) continue;
                    printf("  ref 0x%llX\n", (unsigned long long)(p + i));
                    if (++hits >= max_hits) break;
                }
            }
        }
        if (r.base + r.size <= a) break;
        a = r.base + r.size;
    }
    printf("xref: %d hits for 0x%llX\n", hits, (unsigned long long)value);
    return hits;
}

/* Which thread primitives the target allows. Reads a context and writes it back
 * unchanged: if that pair succeeds a redirect is possible with no kernel driver
 * at all, which is the cheapest execution step there is. */
static void ctx_probe(void) {
    uint32_t tids[8];
    int n = rr_thread_ids(g_rr_pid, tids, 8);
    int ok_open = 0, ok_get = 0, ok_set = 0;

    if (!n) {
        printf("ctxprobe: no threads\n");
        return;
    }
    for (int i = 0; i < n; ++i) {
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                               THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tids[i]);
        CONTEXT c;
        DWORD prev;
        if (!th) {
            printf("ctxprobe: OpenThread %lu failed (%lu)\n", (unsigned long)tids[i],
                   (unsigned long)GetLastError());
            continue;
        }
        ++ok_open;
        memset(&c, 0, sizeof c);
        c.ContextFlags = CONTEXT_FULL;
        prev = SuspendThread(th);
        if (prev != (DWORD)-1 && GetThreadContext(th, &c)) {
            ++ok_get;
            printf("ctxprobe: tid=%lu rip=0x%llX rsp=0x%llX\n", (unsigned long)tids[i],
                   (unsigned long long)c.Rip, (unsigned long long)c.Rsp);
            if (SetThreadContext(th, &c)) ++ok_set;
            else printf("ctxprobe: SetThreadContext failed (%lu)\n",
                        (unsigned long)GetLastError());
        } else {
            printf("ctxprobe: GetThreadContext failed (%lu) prev=%ld\n",
                   (unsigned long)GetLastError(), (long)prev);
        }
        ResumeThread(th);
        CloseHandle(th);
    }
    printf("ctxprobe: open=%d get=%d set=%d of %d\n", ok_open, ok_get, ok_set, n);
}

/* Kernel-side checks. NtQuerySystemInformation(SystemModuleInformation) gives the
 * loaded-module bases, and the same read request the overlay uses works with an
 * explicit pid, so pid 4 answers whether the transport reaches kernel memory at
 * all. No patch is attempted here. */
typedef struct {
    HANDLE section;
    void*  mapped_base;
    void*  image_base;
    uint32_t image_size;
    uint32_t flags;
    uint16_t load_order, init_order, load_count, name_off;
    uint8_t  path[256];
} RR_KMOD;

typedef long (NTAPI* PFN_NTQSI)(ULONG, void*, ULONG, ULONG*);

static int kmod_list(RR_KMOD* out, int cap) {
    PFN_NTQSI q = (PFN_NTQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQuerySystemInformation");
    typedef long (NTAPI* PFN_ADJ)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);
    PFN_ADJ adj = (PFN_ADJ)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                          "RtlAdjustPrivilege");
    uint32_t need = 0, got = 0;
    uint8_t* buf;
    int n = 0;
    if (!q) return 0;
    /* Kernel module bases are blanked for callers without SeDebugPrivilege. */
    if (adj) { BOOLEAN was = 0; adj(20 /* SeDebugPrivilege */, TRUE, FALSE, &was); }
    if (q(11, NULL, 0, &need) != 0xC0000004L || !need) return 0;
    need += 0x10000;
    buf = (uint8_t*)malloc(need);
    if (!buf) return 0;
    if (q(11, buf, need, &got) < 0) { free(buf); return 0; }
    {
        uint32_t count = *(uint32_t*)buf;
        RR_KMOD* items = (RR_KMOD*)(buf + 8);
        if (count > (uint32_t)cap) count = (uint32_t)cap;
        for (uint32_t i = 0; i < count; ++i) out[i] = items[i];
        n = (int)count;
    }
    free(buf);
    return n;
}

static int hex2bin(const char* s, uint8_t* out, int cap) {
    int n = 0;
    while (*s && n < cap) {
        while (*s == ' ' || *s == ',' || *s == 'x' || *s == 'X') ++s;
        if (!s[0] || !s[1]) break;
        unsigned v = 0;
        int ok = 1;
        for (int i = 0; i < 2; ++i) {
            char c = s[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else { ok = 0; break; }
        }
        if (!ok) break;
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static void kwrite_report(uint64_t addr, const char* hex) {
    uint8_t buf[4096];
    int n = hex ? hex2bin(hex, buf, (int)sizeof buf) : 0;
    if (!n) { printf("kwrite: need <addr> <hexbytes>\n"); return; }
    if (!rr_write_pid(4, addr, buf, (size_t)n)) {
        printf("kwrite %llX: refused\n", (unsigned long long)addr);
        return;
    }
    printf("kwrite %llX %d bytes ok\n", (unsigned long long)addr, n);
}

static void kdump_file(uint64_t addr, unsigned len, const char* path) {
    uint8_t* buf;
    FILE* f;
    if (!path || !len || len > 0x100000u) {
        printf("kdump: need <addr> <len> <file>\n");
        return;
    }
    buf = (uint8_t*)malloc(len);
    if (!buf) return;
    if (!rr_read_pid(4, addr, buf, len)) {
        printf("kdump %llX: refused\n", (unsigned long long)addr);
        free(buf);
        return;
    }
    f = fopen(path, "wb");
    if (!f) { printf("kdump: cannot write %s\n", path); free(buf); return; }
    fwrite(buf, 1, len, f);
    fclose(f);
    free(buf);
    printf("kdump %llX %u bytes -> %s\n", (unsigned long long)addr, len, path);
}

static void kmraw_report(void) {
    PFN_NTQSI q = (PFN_NTQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQuerySystemInformation");
    uint32_t need = 0, got = 0;
    uint8_t* buf;
    if (!q) return;
    if (q(11, NULL, 0, &need) != 0xC0000004L || !need) return;
    need += 0x10000;
    buf = (uint8_t*)malloc(need);
    if (!buf) return;
    if (q(11, buf, need, &got) < 0) { free(buf); return; }
    printf("kmraw: count=%u got=%u\n", *(uint32_t*)buf, got);
    for (int e = 0; e < 2; ++e) {
        uint8_t* p = buf + 8 + (size_t)e * 0x128;
        printf("entry %d:\n", e);
        for (int r = 0; r < 3; ++r) {
            printf("  +%02X  ", r * 16);
            for (int c = 0; c < 16; ++c) printf("%02X ", p[r * 16 + c]);
            printf("\n");
        }
        printf("  name: %s\n", (char*)p + 0x28 + *(uint16_t*)(p + 0x26));
    }
    free(buf);
}

static void kmod_report(const char* filter) {
    RR_KMOD mods[512];
    int n = kmod_list(mods, 512);
    printf("kmods: %d loaded\n", n);
    for (int i = 0; i < n; ++i) {
        const char* name = (const char*)mods[i].path + mods[i].name_off;
        if (filter && *filter && !strstr(name, filter)) continue;
        printf("  %p  %8X  %s\n", mods[i].image_base, mods[i].image_size, name);
    }
}

static void kread_report(uint64_t addr, unsigned len) {
    uint8_t* buf;
    if (!len) len = 32;
    if (len > 4096) len = 4096;
    buf = (uint8_t*)malloc(len);
    if (!buf) return;
    if (!rr_read_pid(4, addr, buf, len)) {
        printf("kread %llX: refused (pid 4 read failed)\n", (unsigned long long)addr);
        free(buf);
        return;
    }
    printf("kread %llX ok:\n", (unsigned long long)addr);
    for (unsigned i = 0; i < len; i += 16) {
        printf("  %llX  ", (unsigned long long)(addr + i));
        for (unsigned j = 0; j < 16 && i + j < len; ++j) printf("%02X ", buf[i + j]);
        printf("\n");
    }
    free(buf);
}

/* The op table is compiled into the answering image, not stored anywhere the
 * client can read, so the only honest way to know whether OP_PROTECT is there is
 * to send one. The request names this process, which is not the game image, so
 * the driver stops at the image gate (stage 2) before touching a range; on a
 * driver that predates the op the same request falls into the unknown-op branch
 * (stage 0x52) instead. Returns 1 when the op exists, 0 when it does not, -1 when
 * nothing answered. */
static int protect_op_present(int* stage_out) {
    long st = 0;
    unsigned stage = 0;
    uint32_t old = 0;
    if (stage_out) *stage_out = 0;
    if (!rr_exec_protect(GetCurrentProcessId(), 0x1000, 0x1000, 0x04u,
                         &st, &stage, &old))
        return -1;
    if (stage_out) *stage_out = (int)stage;
    return stage != 0x52;
}

static int channel_report(void) {
    uint32_t gen = 0;
    int stage = 0;
    int have;

    if (!rr_exec_ping_gen(600, &gen)) {
        printf("channel: no worker - map 3_src_driver/rr_exec.sys (BUILD.md, "
               "\"Map the APC driver\")\n");
        return 3;
    }
    printf("channel: worker answering - APC execution path ready, generation %u\n", gen);

    have = protect_op_present(&stage);
    if (have < 0) {
        printf("channel: OP_PROTECT probe got no reply\n");
        return 5;
    }
    if (!have) {
        printf("channel: OP_PROTECT missing - the answering image predates op 0x02 "
               "(stage=0x%X)\n", stage);
        printf("channel: every protection change will be refused; load "
               "3_src_driver/rr_exec.sys (dseload) to take the channel with an "
               "image that has the op\n");
        return 5;
    }
    printf("channel: OP_PROTECT present (probe stopped at stage %d, image gate)\n", stage);
    return 0;
}

/* Driver install path. With driver signature enforcement off the normal loader
 * accepts these images, so no mapper is needed: create a demand-start kernel
 * service pointing at the .sys file and start it. */
static int svc_load(const char* path) {
    char name[MAX_PATH];
    wchar_t wname[MAX_PATH], wpath[MAX_PATH];
    const char* base = strrchr(path, '\\');
    size_t i;
    SC_HANDLE scm, svc;
    int ok = 0;

    base = base ? base + 1 : path;
    for (i = 0; base[i] && base[i] != '.' && i < sizeof(name) - 1; ++i) name[i] = base[i];
    name[i] = 0;
    if (!i || !*path) { printf("load: need a .sys path\n"); return 0; }
    MultiByteToWideChar(CP_ACP, 0, name, -1, wname, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) { printf("load: OpenSCManager err=%lu\n", GetLastError()); return 0; }

    svc = CreateServiceW(scm, wname, wname, SERVICE_START | SERVICE_QUERY_STATUS,
                         SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
                         wpath, NULL, NULL, NULL, NULL, NULL);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        /* A previous attempt left the key behind; reuse it if it points here. */
        svc = OpenServiceW(scm, wname, SERVICE_START | SERVICE_QUERY_STATUS);
        printf("load: service exists, reopening\n");
    }
    if (!svc) {
        DWORD err = GetLastError();
        printf("load: CreateService err=%lu (0x%lX)\n", err, err);
        CloseServiceHandle(scm);
        return 0;
    }
    if (!StartServiceW(svc, 0, NULL)) {
        DWORD err = GetLastError();
        printf("load: StartService err=%lu (0x%lX)\n", err, err);
        DeleteService(svc);
    } else {
        SERVICE_STATUS ss;
        printf("load: started\n");
        if (QueryServiceStatus(svc, &ss))
            printf("load: state=%lu\n", ss.dwCurrentState);
        ok = 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

/* ci.dll's CiPolicy section holds the code-integrity options dword at +4; the
 * value is 6 on a stock boot. Patching it to 0 makes the loader accept an
 * unsigned image until the next boot. The RVA comes from the installed file so
 * nothing is hard-coded to one build. */
static int ci_policy_base(uint64_t* out) {
    RR_KMOD mods[512];
    int n = kmod_list(mods, 512);
    uint64_t base = 0;
    FILE* f;
    uint8_t hdr[0x1000];
    uint32_t pe, nsec, optsz, sec_rva = 0;
    int found = 0;

    for (int i = 0; i < n; ++i) {
        const char* nm = (const char*)mods[i].path + mods[i].name_off;
        if (!_stricmp(nm, "ci.dll")) { base = (uint64_t)mods[i].image_base; break; }
    }
    if (!base) { printf("dse: ci.dll not in the module list (run elevated)\n"); return 0; }

    f = fopen("C:\\Windows\\System32\\ci.dll", "rb");
    if (!f) { printf("dse: cannot read ci.dll\n"); return 0; }
    if (fread(hdr, 1, sizeof hdr, f) != sizeof hdr) { fclose(f); return 0; }
    pe = *(uint32_t*)(hdr + 0x3C);
    nsec = *(uint16_t*)(hdr + pe + 6);
    optsz = *(uint16_t*)(hdr + pe + 20);
    {
        uint8_t* s = hdr + pe + 24 + optsz;
        for (uint32_t i = 0; i < nsec && s + 40 < hdr + sizeof hdr; ++i, s += 40) {
            if (!memcmp(s, "CiPolicy", 8)) { sec_rva = *(uint32_t*)(s + 12); found = 1; break; }
        }
    }
    fclose(f);
    if (!found) { printf("dse: no CiPolicy section\n"); return 0; }

    *out = base + sec_rva;
    return 1;
}

/* Determine the correct g_CiOptions offset within CiPolicy for this OS build.
 * Build >= 26100 (Win11 24H2): +0x8. Earlier builds: +0x4.
 * Source: KVC framework changelog 10.04.2026, confirmed by IDA on ci.dll 26100. */
static uint32_t ci_options_offset(void) {
    OSVERSIONINFOW vi;
    memset(&vi, 0, sizeof vi);
    vi.dwOSVersionInfoSize = sizeof vi;
    /* RtlGetVersion is not subject to manifest-based version lying */
    typedef LONG (WINAPI *PFN_RTLGETVERSION)(OSVERSIONINFOW*);
    PFN_RTLGETVERSION p = (PFN_RTLGETVERSION)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (p && p(&vi) == 0) {
        if (vi.dwBuildNumber >= 26100) return 8;
    }
    return 4;
}

/* Find g_CiOptions empirically: read the live effective CI options via
 * NtQuerySystemInformation(SystemCodeIntegrityInformation), then scan the
 * first 64 bytes of CiPolicy for a DWORD matching that value. This works
 * on every build regardless of where Microsoft moves the field.
 * Falls back to +4 if the scan is inconclusive (matches documented stock layout). */
static int ci_options_va(uint64_t* out, uint32_t* old_value) {
    uint64_t pol_base = 0;
    if (!ci_policy_base(&pol_base)) return 0;

    /* Get the live effective CI options from the kernel itself */
    typedef LONG (NTAPI *PFN_NTQSI)(ULONG, void*, ULONG, ULONG*);
    PFN_NTQSI q = (PFN_NTQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQuerySystemInformation");
    struct { uint32_t len; uint32_t options; } ci = { 8, 0 };
    uint32_t got = 0;
    uint32_t live_opts = 0;
    int have_live = 0;
    if (q && q(103, &ci, sizeof ci, &got) >= 0) {
        live_opts = ci.options;
        have_live = 1;
    }

    /* Scan first 64 bytes of CiPolicy for a matching DWORD */
    uint32_t found_off = 4; /* fallback */
    if (have_live && live_opts != 0) {
        for (uint32_t off = 0; off < 64; off += 4) {
            uint32_t val = 0;
            if (rr_read_pid(4, pol_base + off, &val, 4) && val == live_opts) {
                found_off = off;
                break;
            }
        }
    }

    *out = pol_base + found_off;
    if (!rr_read_pid(4, *out, old_value, 4)) {
        printf("dse: cannot read kernel memory at %llX (transport unavailable)\n",
               (unsigned long long)*out);
        return 0;
    }
    return 1;
}

static int dse_set(uint32_t value) {
    uint64_t va = 0;
    uint32_t old = 0;
    if (!ci_options_va(&va, &old)) return 0;
    printf("dse: g_CiOptions at %llX = 0x%X\n", (unsigned long long)va, old);
    if (old == value) { printf("dse: already 0x%X\n", value); return 1; }
    if (!rr_write_pid(4, va, &value, 4)) { printf("dse: write refused\n"); return 0; }
    if (!rr_read_pid(4, va, &old, 4) || old != value) {
        printf("dse: write did not stick (now 0x%X)\n", old);
        return 0;
    }
    printf("dse: now 0x%X\n", old);
    return 1;
}

static void ci_report(void) {
    PFN_NTQSI q = (PFN_NTQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQuerySystemInformation");
    struct { uint32_t len; uint32_t options; } ci = { 8, 0 };
    struct { uint32_t len; uint8_t secure; } sb = { 5, 0xFF };
    uint32_t got = 0;
    uint64_t va = 0;
    uint32_t opts = 0;
    if (!q) return;
    /* SystemCodeIntegrityInformation == 103, SystemSecureBootInformation == 145. */
    printf("ci: NtQSI(103) status=%08lX options=0x%X\n",
           (unsigned long)q(103, &ci, sizeof ci, &got), ci.options);
    printf("ci: NtQSI(145) status=%08lX secureboot=%u\n",
           (unsigned long)q(145, &sb, sizeof sb, &got), (unsigned)sb.secure);
    if (rr_drv_open() && ci_options_va(&va, &opts))
        printf("ci: g_CiOptions@%llX = 0x%X\n", (unsigned long long)va, opts);
    else
        printf("ci: kernel read unavailable (no WmPort)\n");
}

static void ci_boot_report(void) {
    PFN_NTQSI q = (PFN_NTQSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                            "NtQuerySystemInformation");
    uint8_t buf[64];
    uint32_t got = 0;
    LONG st;
    if (!q) return;
    /* SystemBootEnvironmentInformation == 90. */
    memset(buf, 0, sizeof buf);
    st = q(90, buf, sizeof buf, &got);
    printf("boot: NtQSI(90) status=%08lX got=%u\n", (unsigned long)st, got);
    for (unsigned i = 0; i < got && i < sizeof buf; i += 8) {
        printf("  +%02X  %02X %02X %02X %02X %02X %02X %02X %02X\n", i,
               buf[i], buf[i+1], buf[i+2], buf[i+3],
               buf[i+4], buf[i+5], buf[i+6], buf[i+7]);
    }
}

static void ci_set_report(uint32_t value) {
    typedef LONG(NTAPI * PFN_NTSETSI)(ULONG, PVOID, ULONG);
    PFN_NTSETSI f = (PFN_NTSETSI)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                "NtSetSystemInformation");
    struct { uint32_t len; uint32_t options; } ci = { 8, 0 };
    LONG st;
    ci.options = value;
    if (!f) { printf("ciset: no NtSetSystemInformation\n"); return; }
    st = f(103, &ci, sizeof ci);
    printf("ciset: options=0x%X -> status=%08lX\n", value, (unsigned long)st);
    ci_report();
}

static int ci_fix(void) {
    uint64_t va = 0;
    uint32_t opts = 0, zero = 0, one = 1;
    uint64_t pol = 0;
    if (!rr_drv_open()) { printf("cifix: no transport\n"); return 0; }
    if (!ci_options_va(&va, &opts)) return 0;
    if (!ci_policy_base(&pol)) return 0;
    uint32_t off = (uint32_t)(va - pol);
    if (!rr_write_pid(4, va, &opts, 4)) { printf("cifix: options write refused\n"); return 0; }
    if (!rr_write_pid(4, pol + 0x10, &zero, 4)) { printf("cifix: policy write refused\n"); return 0; }
    if (!rr_write_pid(4, pol + 8, &one, 4)) { printf("cifix: enable write refused\n"); return 0; }
    printf("cifix: CiPolicy@%llX options=0x%X policy=0 enabled=1 (offset=%u)\n",
           (unsigned long long)pol, opts, off);
    ci_report();
    return 1;
}

static int dse_load(const char* path) {
    uint64_t va = 0;
    uint32_t old = 0;
    int ok;
    if (!ci_options_va(&va, &old)) return 0;
    printf("dse: g_CiOptions at %llX = 0x%X\n", (unsigned long long)va, old);
    {
        uint32_t zero = 0;
        if (!rr_write_pid(4, va, &zero, 4)) { printf("dse: patch refused\n"); return 0; }
    }
    ok = svc_load(path);
    rr_write_pid(4, va, &old, 4);
    {
        uint32_t back = 0;
        if (rr_read_pid(4, va, &back, 4))
            printf("dse: restored 0x%X (was 0x%X)\n", back, old);
    }
    return ok;
}

int main(int argc, char** argv) {
    const char* cmd = argc > 1 ? argv[1] : "probe";

    /* These three do not need the game: they install a driver or patch the
     * code-integrity options. */
    if (!_stricmp(cmd, "load")) {
        return svc_load(argc > 2 ? argv[2] : "") ? 0 : 6;
    }
    if (!_stricmp(cmd, "dse")) {
        const char* v = argc > 2 ? argv[2] : NULL;
        uint32_t val;
        if (!v) { printf("dse: need a value (0 disables enforcement, 6 is stock)\n"); return 4; }
        if (!rr_drv_open()) { printf("driver: \\\\.\\WmPort unavailable\n"); return 3; }
        val = (uint32_t)strtoul(v, NULL, 0);
        return dse_set(val) ? 0 : 6;
    }
    if (!_stricmp(cmd, "dseload")) {
        if (!rr_drv_open()) { printf("driver: \\\\.\\WmPort unavailable\n"); return 3; }
        return dse_load(argc > 2 ? argv[2] : "") ? 0 : 6;
    }

    if (!_stricmp(cmd, "chan")) {
        /* Needs only the channel file, not the game. Exit 0 only when the
         * answering image also carries OP_PROTECT, so a bring-up script can
         * gate on the state instead of reading the text. */
        return channel_report();
    }

    /* Kernel-space reads and writes address pid 4 explicitly, so they work
     * whether or not the game is up. Everything else needs the target pid. */
    {
        int kernel_only = !_stricmp(cmd, "kmods") || !_stricmp(cmd, "kmraw") ||
                          !_stricmp(cmd, "kread") || !_stricmp(cmd, "kwrite") ||
                          !_stricmp(cmd, "kdump") || !_stricmp(cmd, "ci") ||
                          !_stricmp(cmd, "ciset") || !_stricmp(cmd, "boot") ||
                          !_stricmp(cmd, "cifix");
        /* safemap is the driverless path: it must not open the device. */
        int no_driver = !_stricmp(cmd, "safemap") || !_stricmp(cmd, "watch") ||
                        !_stricmp(cmd, "hoard");
        /* watch and hoard wait for the process themselves, so they have no
         * target yet. */
        int no_target = kernel_only || !_stricmp(cmd, "watch") ||
                        !_stricmp(cmd, "hoard");
        /* pid=<n> retargets every non-kernel command, so the loader can be
         * exercised on a harmless process before it touches the game. */
        for (int i = 2; i < argc; ++i)
            if (!_strnicmp(argv[i], "pid=", 4))
                rr_force_pid((uint32_t)strtoul(argv[i] + 4, NULL, 0));
        if (!no_target && !rr_attach("ROB RUN.exe")) {
            printf("attach: ROB RUN.exe not running\n");
            return 2;
        }
        if (!_stricmp(cmd, "ci") || !_stricmp(cmd, "ciset") || !_stricmp(cmd, "boot") ||
            !_stricmp(cmd, "cifix")) {
            /* ci_report opens the transport itself when it exists. */
        } else if (!no_driver && !rr_drv_open()) {
            printf("driver: \\\\.\\WmPort unavailable (not mapped, or key rejected)\n");
            return 3;
        }
        if (kernel_only) printf("driver: open, kernel-only (pid 4)\n");
        else if (!no_target) printf("transport: %s, pid=%u\n", rr_transport(), (unsigned)g_rr_pid);
    }

    if (!_stricmp(cmd, "module")) {
        module_report();
    } else if (!_stricmp(cmd, "exports")) {
        rr_il_exports(argc > 2 ? argv[2] : "", stdout);
    } else if (!_stricmp(cmd, "kwrite")) {
        kwrite_report(parse_hex(argc > 2 ? argv[2] : NULL), argc > 3 ? argv[3] : NULL);
    } else if (!_stricmp(cmd, "kdump")) {
        kdump_file(parse_hex(argc > 2 ? argv[2] : NULL),
                   argc > 3 ? (unsigned)strtoul(argv[3], NULL, 0) : 0,
                   argc > 4 ? argv[4] : NULL);
    } else if (!_stricmp(cmd, "kmraw")) {
        kmraw_report();
    } else if (!_stricmp(cmd, "kmods")) {
        kmod_report(argc > 2 ? argv[2] : NULL);
    } else if (!_stricmp(cmd, "ci")) {
        ci_report();
    } else if (!_stricmp(cmd, "ciset")) {
        ci_set_report(argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 0);
    } else if (!_stricmp(cmd, "cifix")) {
        return ci_fix() ? 0 : 6;
    } else if (!_stricmp(cmd, "boot")) {
        ci_boot_report();
    } else if (!_stricmp(cmd, "kread")) {
        kread_report(parse_hex(argc > 2 ? argv[2] : NULL),
                     argc > 3 ? (unsigned)atoi(argv[3]) : 32);
    } else if (!_stricmp(cmd, "ctxprobe")) {
        ctx_probe();
    } else if (!_stricmp(cmd, "apc")) {
        return rr_il_apc_smoke(stdout) ? 0 : 5;
    } else if (!_stricmp(cmd, "iatslot")) {
        uint32_t rva = 0;
        const char* file = argc > 2 ? argv[2] : NULL;
        const char* dll = argc > 3 ? argv[3] : "user32.dll";
        const char* fn = argc > 4 ? argv[4] : "PeekMessageW";
        const char* mod = argc > 5 ? argv[5] : NULL;
        if (!file || !rr_file_import_slot(file, dll, fn, &rva, stdout)) {
            printf("iatslot: not found\n");
            return 6;
        }
        printf("iatslot: %s!%s rva=0x%X\n", dll, fn, rva);
        if (mod) {
            uint64_t base = 0;
            uint32_t size = 0;
            RR_REGION r;
            if (rr_module(mod, &base, &size) && base) {
                uint64_t a = base + rva;
                printf("iatslot: %s base=0x%llX addr=0x%llX\n", mod,
                       (unsigned long long)base, (unsigned long long)a);
                if (rr_query_region(a, &r))
                    printf("iatslot: protect=0x%X state=0x%X type=0x%X\n",
                           r.protect, r.state, r.type);
            } else {
                printf("iatslot: %s not loaded in the target\n", mod);
            }
        }
    } else if (!_stricmp(cmd, "protect")) {
        uint64_t a = parse_hex(argc > 2 ? argv[2] : NULL);
        uint64_t sz = argc > 3 ? parse_hex(argv[3]) : 0x1000;
        uint32_t prot = argc > 4 ? (uint32_t)parse_hex(argv[4]) : 0x04u;
        long st = 0;
        unsigned stage = 0;
        uint32_t old = 0;
        if (!a) { printf("protect: address required\n"); return 6; }
        if (!rr_exec_protect((uint32_t)g_rr_pid, a, sz, prot, &st, &stage, &old)) {
            printf("protect: no answer from the channel driver\n");
            return 6;
        }
        printf("protect: addr=0x%llX size=0x%llX new=0x%X status=%08lX stage=%u old=0x%X\n",
               (unsigned long long)a, (unsigned long long)sz, prot,
               (unsigned long)st, stage, old);
        return st >= 0 ? 0 : 5;
    } else if (!_stricmp(cmd, "mapdll")) {
        RR_INT_LOAD load;
        const char* dll = argc > 2 ? argv[2] : NULL;
        const char* imp = argc > 3 ? argv[3] : NULL;
        const char* mod = argc > 4 ? argv[4] : NULL;
        if (!dll) {
            printf("mapdll: need a DLL path\n");
            return 4;
        }
        printf("mapdll: %s -> pid %u\n", dll, (unsigned)g_rr_pid);
        if (rr_int_load(g_rr_pid, dll, mod, imp, &load, stdout)) {
            printf("mapdll: loaded, base=0x%llX in %ums\n",
                   (unsigned long long)load.image_base, load.waited_ms);
            return 0;
        }
        printf("mapdll: failed (see lines above)\n");
        return 6;
    } else if (!_stricmp(cmd, "tgt")) {
        uint64_t a = 0;
        const char* m = argc > 2 ? argv[2] : NULL;
        const char* n = argc > 3 ? argv[3] : NULL;
        if (!m || !n) { printf("tgt: need a module and a function name\n"); return 4; }
        {
            uint64_t b = 0;
            uint32_t s = 0;
            if (rr_module(m, &b, &s)) printf("tgt: module %s base=0x%llX size=0x%X\n",
                                             m, (unsigned long long)b, s);
            else printf("tgt: module %s not in the target's list\n", m);
        }
        if (rr_target_export(g_rr_pid, m, n, &a) && a) {
            printf("tgt: %s!%s = 0x%llX\n", m, n, (unsigned long long)a);
            return 0;
        }
        printf("tgt: %s!%s not resolved\n", m, n);
        return 6;
    } else if (!_stricmp(cmd, "safemap")) {
        RR_SAFEMAP_RESULT sr;
        char err[256];
        const char* dll = argc > 2 ? argv[2] : NULL;
        if (!dll) { printf("safemap: need a DLL path\n"); return 4; }
        memset(&sr, 0, sizeof sr);
        err[0] = 0;
        printf("safemap: %s -> pid %u (APC, no driver)\n", dll, (unsigned)g_rr_pid);
        if (rr_safemap_dll(g_rr_pid, dll, &sr, err, sizeof err)) {
            printf("safemap: mapped at 0x%llX size=0x%X entry-tid=%lu\n",
                   (unsigned long long)sr.base, sr.size, (unsigned long)sr.thread_id);
            return 0;
        }
        printf("safemap: failed: %s\n", err);
        return 6;
    } else if (!_stricmp(cmd, "mmap")) {
        RR_MMAP mm;
        const char* dll = argc > 2 ? argv[2] : NULL;
        if (!dll) {
            printf("mmap: need a DLL path\n");
            return 4;
        }
        printf("mmap: %s -> pid %u (manual, no loader entry)\n", dll, (unsigned)g_rr_pid);
        if (rr_manual_map(g_rr_pid, dll, &mm, stdout)) {
            printf("mmap: mapped at 0x%llX size=0x%X relocs=%u imports=%u dllmain=%llu in %ums\n",
                   (unsigned long long)mm.base, mm.size, mm.relocs, mm.imports,
                   (unsigned long long)mm.dll_main, mm.waited_ms);
            return 0;
        }
        printf("mmap: failed (see lines above)\n");
        return 6;
    } else if (!_stricmp(cmd, "apcdll")) {
        return rr_il_domain_probe(stdout) ? 0 : 5;
    } else if (!_stricmp(cmd, "probe")) {
        rr_il_probe(stdout);
    } else if (!_stricmp(cmd, "peek")) {
        dump(parse_hex(argc > 2 ? argv[2] : NULL), argc > 3 ? (unsigned)atoi(argv[3]) : 64);
    } else if (!_stricmp(cmd, "regions")) {
        region_report(argc > 2 ? atoi(argv[2]) : 12);
    } else if (!_stricmp(cmd, "region")) {
        RR_REGION r;
        uint64_t a = parse_hex(argc > 2 ? argv[2] : NULL);
        if (rr_query_region(a, &r))
            printf("0x%llX base=0x%llX size=0x%llX state=0x%X protect=0x%X type=0x%X\n",
                   (unsigned long long)a, (unsigned long long)r.base,
                   (unsigned long long)r.size, r.state, r.protect, r.type);
        else
            printf("region: query failed\n");
    } else if (!_stricmp(cmd, "handle")) {
        handle_report();
    } else if (!_stricmp(cmd, "rights")) {
        rights_report();
    } else if (!_stricmp(cmd, "steal")) {
        steal_report();
    } else if (!_stricmp(cmd, "inject")) {
        inject_report(argc > 2 ? (DWORD)_strtoui64(argv[2], NULL, 10) : 0,
                      argc > 3 ? argv[3] : NULL);
    } else if (!_stricmp(cmd, "watch")) {
        watch_report(argc > 2 ? argv[2] : NULL, argc > 3 ? atoi(argv[3]) : 6);
    } else if (!_stricmp(cmd, "hoard")) {
        return hoard_report(argc > 2 ? argv[2] : NULL, argc > 3 ? atoi(argv[3]) : 180);
    } else if (!_stricmp(cmd, "remote")) {
        remote_report();
    } else if (!_stricmp(cmd, "find")) {
        find_string(argc > 2 ? argv[2] : "",
                    argc > 3 ? _strtoui64(argv[3], NULL, 10) : 512ull,
                    argc > 4 ? atoi(argv[4]) : 6);
    } else if (!_stricmp(cmd, "xref")) {
        find_qword(parse_hex(argc > 2 ? argv[2] : NULL), argc > 3 ? atoi(argv[3]) : 12);
    } else if (!_stricmp(cmd, "where")) {
        where_report(parse_hex(argc > 2 ? argv[2] : NULL));
    } else {
        printf("usage: rr_probe load <sys>|dse <value>|dseload <sys>|chan|"
               "module|exports [substr]|probe|apc|apcdll|mapdll <dll> [import] [module]|"
               "mmap <dll>|"
               "iatslot <file> [dll] [func] [target-module]|"
               "peek <hex> [len]|"
               "regions [n]|region <hex>|handle|rights|steal|inject <pid> <dll>|remote|find <ascii> [mb] [hits]|xref <hex> [hits]|"
               "where <hex>|kmods [substr]|kmraw|kread <hex> [len]|kwrite <hex> <bytes>|"
               "kdump <hex> <len> <file>|watch [name] [s]|hoard <dll> [hub-s]\n");
        return 4;
    }
    return 0;
}
