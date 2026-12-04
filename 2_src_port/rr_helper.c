/* rr_helper.c - runs inside an EAC-unprotected process (Steam overlay,
 * crashpad handler, crash handler) and reports what that process is allowed
 * to do to ROB RUN.exe.
 *
 * The interesting question changed: EAC strips VM_WRITE everywhere, but it
 * granted VM_READ to the Steam overlay process. If a Valve process really can
 * read the game, an external ESP can live there with no driver and no admin.
 *
 * Target pid: "--attach <pid>" if present, else the first "ROB RUN.exe".
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include "rr_safemap.h"

static void hlog(const char* fmt, ...) {
    char dir[MAX_PATH];
    char path[MAX_PATH];
    const char* base = getenv("LOCALAPPDATA");
    FILE* f;
    va_list ap;
    if (!base || !*base) return;
    _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\RobRun", base);
    CreateDirectoryA(dir, NULL);
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\helper.log", dir);
    f = fopen(path, "a");
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

typedef LONG (NTAPI* PFN_NTQO)(HANDLE, ULONG, void*, ULONG, ULONG*);
typedef LONG (NTAPI* PFN_NTQIP)(HANDLE, ULONG, void*, ULONG, ULONG*);

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    wchar_t* Buffer;
} H_USTR;

typedef struct {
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
} H_OBI;

typedef struct {
    void* Reserved1;
    void* PebBaseAddress;
    void* Reserved2[2];
    ULONG_PTR UniqueProcessId;
    void* Reserved3;
} H_PBI;

static DWORD find_pid(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    DWORD pid = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    memset(&pe, 0, sizeof pe);
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (!_wcsicmp(pe.szExeFile, name)) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static DWORD attached_pid(void) {
    const wchar_t* cmd = GetCommandLineW();
    const wchar_t* p = wcsstr(cmd, L"--attach");
    if (!p) return 0;
    p += 8;
    while (*p == L' ' || *p == L'\t') ++p;
    return (DWORD)_wtoi(p);
}

static ACCESS_MASK granted(HANDLE h, PFN_NTQO ntqo) {
    H_OBI obi;
    memset(&obi, 0, sizeof obi);
    if (ntqo && ntqo(h, 0, &obi, sizeof obi, NULL) >= 0) return obi.GrantedAccess;
    return 0;
}

static void read_test(DWORD target, HANDLE h, PFN_NTQO ntqo) {
    ACCESS_MASK acc = granted(h, ntqo);
    HANDLE snap;
    MODULEENTRY32W me;
    unsigned char buf[0x40];
    SIZE_T got = 0;

    if (!(acc & PROCESS_VM_READ)) {
        hlog("read: no VM_READ (access 0x%08lX)", (unsigned long)acc);
        return;
    }
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, target);
    if (snap == INVALID_HANDLE_VALUE) {
        hlog("read: module snapshot failed (%lu)", (unsigned long)GetLastError());
        return;
    }
    memset(&me, 0, sizeof me);
    me.dwSize = sizeof me;
    if (Module32FirstW(snap, &me)) {
        hlog("read: main module %ls base=%p size=0x%X", me.szModule,
             me.modBaseAddr, (unsigned)me.modBaseSize);
        if (ReadProcessMemory(h, me.modBaseAddr, buf, sizeof buf, &got))
            hlog("read: RPM ok, %llu bytes, magic %02X%02X", (unsigned long long)got,
                 buf[0], buf[1]);
        else
            hlog("read: RPM failed (%lu)", (unsigned long)GetLastError());
    } else {
        hlog("read: Module32First failed (%lu)", (unsigned long)GetLastError());
    }
    CloseHandle(snap);
}

/* Walk our own handle table for a Process handle whose pid is the game. */
static HANDLE find_own_process_handle(DWORD target, PFN_NTQO ntqo,
                                      PFN_NTQIP ntqip, ACCESS_MASK* out_acc) {
    unsigned h;
    for (h = 4; h < 0x40000; h += 4) {
        unsigned char buf[0x200];
        ULONG ret = 0;
        H_USTR* type;
        H_PBI pbi;
        HANDLE cand = (HANDLE)(uintptr_t)h;
        if (ntqo(cand, 2, buf, sizeof buf, &ret) < 0) continue;
        type = (H_USTR*)buf;
        if (!type->Buffer || !type->Length) continue;
        if (_wcsicmp(type->Buffer, L"Process") != 0) continue;
        memset(&pbi, 0, sizeof pbi);
        if (ntqip(cand, 0, &pbi, sizeof pbi, NULL) < 0) continue;
        if ((DWORD)(uintptr_t)pbi.UniqueProcessId != target) continue;
        *out_acc = granted(cand, ntqo);
        return cand;
    }
    return NULL;
}

static void helper_run(void) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    PFN_NTQO ntqo = (PFN_NTQO)(void*)GetProcAddress(nt, "NtQueryObject");
    PFN_NTQIP ntqip = (PFN_NTQIP)(void*)GetProcAddress(nt, "NtQueryInformationProcess");
    DWORD target = attached_pid();
    HANDLE h;
    ACCESS_MASK acc;
    char self[MAX_PATH] = { 0 };
    static const struct { const char* name; ACCESS_MASK mask; } t[] = {
        { "VM_READ",       PROCESS_VM_READ },
        { "VM_WRITE",      PROCESS_VM_WRITE },
        { "VM_OPERATION",  PROCESS_VM_OPERATION },
        { "CREATE_THREAD", PROCESS_CREATE_THREAD },
        { "QUERY_INFO",    PROCESS_QUERY_INFORMATION },
        { "QUERY_LIMITED", PROCESS_QUERY_LIMITED_INFORMATION },
        { "ALL_ACCESS",    PROCESS_ALL_ACCESS },
    };
    unsigned i;

    GetModuleFileNameA(NULL, self, sizeof self);
    if (!target) target = find_pid(L"ROB RUN.exe");
    hlog("helper: pid %u [%s] -> target %u", (unsigned)GetCurrentProcessId(), self,
         (unsigned)target);
    if (!target) { hlog("helper: game not found"); return; }

    h = find_own_process_handle(target, ntqo, ntqip, &acc);
    if (h) {
        hlog("helper: owned game handle 0x%X access 0x%08lX", (unsigned)(uintptr_t)h,
             (unsigned long)acc);
        read_test(target, h, ntqo);
    }

    for (i = 0; i < sizeof t / sizeof t[0]; ++i) {
        HANDLE o = OpenProcess(t[i].mask, FALSE, target);
        if (!o) {
            hlog("helper: OpenProcess %-13s -> failed (%lu)", t[i].name,
                 (unsigned long)GetLastError());
            continue;
        }
        acc = granted(o, ntqo);
        hlog("helper: OpenProcess %-13s request 0x%08lX granted 0x%08lX%s",
             t[i].name, (unsigned long)t[i].mask, (unsigned long)acc,
             (acc & t[i].mask) == t[i].mask ? " FULL" : " STRIPPED");
        if (t[i].mask == PROCESS_VM_READ && (acc & PROCESS_VM_READ))
            read_test(target, o, ntqo);
        CloseHandle(o);
    }
}

static DWORD WINAPI thread_main(LPVOID unused) {
    (void)unused;
    helper_run();
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        CreateThread(NULL, 0, thread_main, NULL, 0, NULL);
    }
    return TRUE;
}
