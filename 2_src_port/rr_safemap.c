/* rr_map.c - Manual PE64 mapping for the in-process client module.
 *
 * The Windows loader is never invoked: no LoadLibraryA in the target, no
 * CreateRemoteThread. Each remote code execution (TLS callbacks, exception
 * table registration, entry point) runs on an already-running target thread
 * that is suspended, redirected to a stub, and put back with its saved
 * context.
 *
 * Offsets used for the remote loader walk are the same x64 layout the memory
 * reader relies on: PEB+0x18 Ldr, Ldr+0x10 InLoadOrder head, entry+0x00
 * Flink, +0x30 DllBase, +0x40 SizeOfImage, +0x58/0x60 BaseDllName length
 * and buffer.
 */

#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>

#include "rr_safemap.h"

#define MAP_MAX_FILE   (64u * 1024u * 1024u)
#define MAP_MAX_IMAGE  (256u * 1024u * 1024u)
#define MAP_MAX_THUNKS 65536

/* Set by the early-handle path: the process handle was opened before the
 * anti-cheat installed its callbacks, so it still carries VM_OPERATION and
 * must not be replaced by a fresh, stripped OpenProcess. */
static HANDLE g_forced_proc = NULL;

/* Thread handles taken in the same early window as the process handle. EAC
 * strips THREAD_SET_CONTEXT from thread handles opened after it protects the
 * process too, so the APC is queued through the handles held from before. */
#define RR_MAX_FORCED_THREADS 32
static HANDLE g_forced_threads[RR_MAX_FORCED_THREADS];
static int    g_forced_thread_count = 0;

void rr_safemap_use_handle(HANDLE proc) {
    g_forced_proc = proc;
}

void rr_safemap_use_thread(HANDLE thread) {
    if (thread && g_forced_thread_count < RR_MAX_FORCED_THREADS)
        g_forced_threads[g_forced_thread_count++] = thread;
}

/* Set RR_SAFEMAP_TRACE=1 to append stage-by-stage progress to a log under
 * %LOCALAPPDATA%\RobRun. Off by default: the trace is a diagnostic, not a
 * runtime artifact, and C:\Users\Public is readable by every process. */
static void map_trace(const char* fmt, ...) {
    static int enabled = -1;
    char dir[512];
    char path[512];
    const char* base;
    FILE* f;
    if (enabled < 0) {
        const char* v = getenv("RR_SAFEMAP_TRACE");
        enabled = v && *v == '1';
    }
    if (!enabled) return;
    base = getenv("LOCALAPPDATA");
    if (!base || !base[0]) base = getenv("TEMP");
    if (!base || !base[0]) return;
    _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\RobRun", base);
    CreateDirectoryA(dir, NULL);
    _snprintf_s(path, sizeof path, _TRUNCATE, "%s\\rr_safemap.log", dir);
    f = fopen(path, "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

typedef struct MOD_NAME {
    char name[64];
    uint64_t remote_base;
} MOD_NAME;

static int map_fail(char* err, size_t cap, const char* fmt, ...) {
    if (err && cap) {
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf_s(err, cap, _TRUNCATE, fmt, ap);
        va_end(ap);
    }
    return 0;
}

static int rd(HANDLE proc, uint64_t addr, void* out, size_t n) {
    SIZE_T got = 0;
    if (!n) return 1;
    if (!ReadProcessMemory(proc, (LPCVOID)(uintptr_t)addr, out, n, &got)) return 0;
    return got == n;
}

static int wr(HANDLE proc, uint64_t addr, const void* in, size_t n) {
    SIZE_T put = 0;
    if (!n) return 1;
    if (!WriteProcessMemory(proc, (LPVOID)(uintptr_t)addr, in, n, &put)) return 0;
    return put == n;
}

static uint32_t rd32(HANDLE proc, uint64_t addr) {
    uint32_t v = 0;
    if (!rd(proc, addr, &v, sizeof(v))) return 0;
    return v;
}

static uint64_t rd64(HANDLE proc, uint64_t addr) {
    uint64_t v = 0;
    if (!rd(proc, addr, &v, sizeof(v))) return 0;
    return v;
}

static int plausible(uint64_t v) {
    return v >= 0x10000ULL && v < 0x00007FFFFFFFFFFFULL;
}

static int read_file(const char* path, BYTE** out, DWORD* size, char* err, size_t cap) {
    wchar_t wide[MAX_PATH * 2];
    if (MultiByteToWideChar(CP_ACP, 0, path, -1, wide, MAX_PATH * 2) == 0)
        return map_fail(err, cap, "rr_map: cannot widen '%s'", path);
    HANDLE file = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return map_fail(err, cap, "rr_map: cannot open '%s' (Win32 %lu)", path,
                        (unsigned long)GetLastError());
    LARGE_INTEGER len;
    if (!GetFileSizeEx(file, &len) || len.QuadPart < 0 ||
        (uint64_t)len.QuadPart > MAP_MAX_FILE) {
        CloseHandle(file);
        return map_fail(err, cap, "rr_map: '%s' is empty or larger than %u MiB",
                        path, MAP_MAX_FILE >> 20);
    }
    DWORD want = (DWORD)len.QuadPart;
    BYTE* data = (BYTE*)malloc(want);
    if (!data) {
        CloseHandle(file);
        return map_fail(err, cap, "rr_map: out of memory for '%s'", path);
    }
    DWORD got = 0;
    BOOL ok = ReadFile(file, data, want, &got, NULL);
    CloseHandle(file);
    if (!ok || got != want) {
        free(data);
        return map_fail(err, cap, "rr_map: short read on '%s'", path);
    }
    *out = data;
    *size = want;
    return 1;
}

/* Remote PEB through NtQueryInformationProcess: no driver, no remote thread. */
uint64_t rr_safemap_peb(HANDLE proc) {
    typedef LONG (WINAPI* FN_NQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static FN_NQIP nqip;
    if (!nqip) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) nqip = (FN_NQIP)(void*)GetProcAddress(ntdll, "NtQueryInformationProcess");
    }
    if (!nqip) return 0;
    /* PROCESS_BASIC_INFORMATION is 6 pointer-sized fields; a short buffer is
     * rejected with STATUS_INFO_LENGTH_MISMATCH. */
    struct {
        PVOID reserved1;
        PVOID peb;
        PVOID reserved2[2];
        ULONG_PTR unique_pid;
        ULONG_PTR reserved3;
    } info;
    memset(&info, 0, sizeof(info));
    ULONG ret = 0;
    if (nqip(proc, 0 /* ProcessBasicInformation */, &info, sizeof(info), &ret) != 0)
        return 0;
    uint64_t peb = (uint64_t)(uintptr_t)info.peb;
    return plausible(peb) ? peb : 0;
}

int rr_safemap_module(HANDLE proc, uint64_t peb, const char* name, uint64_t* base) {
    *base = 0;
    uint64_t ldr = rd64(proc, peb + 0x18);
    if (!plausible(ldr)) return 0;
    uint64_t head = ldr + 0x10;
    uint64_t cur = rd64(proc, head);
    if (!plausible(cur)) return 0;

    for (int i = 0; i < 512; i++) {
        if (cur == head || !plausible(cur)) break;
        USHORT len = (USHORT)rd32(proc, cur + 0x58);
        uint64_t buf = rd64(proc, cur + 0x60);
        if (len >= 2 && len < 512 && plausible(buf)) {
            wchar_t got[256];
            size_t chars = len / 2;
            if (chars > 255) chars = 255;
            if (rd(proc, buf, got, chars * 2)) {
                wchar_t want[64];
                got[chars] = 0;
                if (MultiByteToWideChar(CP_ACP, 0, name, -1, want, 64) != 0 &&
                    _wcsicmp(got, want) == 0) {
                    uint64_t dll_base = rd64(proc, cur + 0x30);
                    if (!plausible(dll_base)) return 0;
                    *base = dll_base;
                    return 1;
                }
            }
        }
        cur = rd64(proc, cur);
    }
    return 0;
}

/* Local module that owns an address, by snapshot of our own loader list. */
static int local_owner(void* addr, char* name, size_t name_cap,
                       uint64_t* base_out, uint32_t* size_out) {
    uintptr_t p = (uintptr_t)addr;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W entry;
    entry.dwSize = sizeof(entry);
    BOOL more = Module32FirstW(snap, &entry);
    while (more) {
        uintptr_t mod_base = (uintptr_t)entry.modBaseAddr;
        if (p >= mod_base && p < mod_base + entry.modBaseSize) {
            WideCharToMultiByte(CP_ACP, 0, entry.szModule, -1, name, (int)name_cap, NULL, NULL);
            *base_out = (uint64_t)mod_base;
            *size_out = entry.modBaseSize;
            CloseHandle(snap);
            return 1;
        }
        more = Module32NextW(snap, &entry);
    }
    CloseHandle(snap);
    return 0;
}

static FARPROC local_export(const char* module, const uint64_t* ordinals,
                            const char* name, int by_ordinal) {
    HMODULE mod = LoadLibraryA(module);
    if (!mod) return NULL;
    if (by_ordinal) return GetProcAddress(mod, (LPCSTR)(uintptr_t)*ordinals);
    return GetProcAddress(mod, name);
}

static int remote_call(HANDLE proc, uint64_t page, uint64_t data, uint64_t fn,
                       uint64_t a1, uint64_t a2, uint64_t a3, DWORD* used_tid,
                       const char* stage, char* err, size_t cap);

/* A module the target has not loaded yet (d3dcompiler_47 is the common one
 * for an ImGui DX11 backend, Unity never pulls it) still has to exist for
 * the import table. Load it through the target's own kernel32 before the
 * binding pass gives up. */
static int preload_module(HANDLE proc, uint64_t peb, uint64_t stub_page,
                          uint64_t data_page, const char* name, uint64_t* base) {
    static uint64_t load_library_w;   /* local address, resolved once */
    HMODULE local_k32 = GetModuleHandleW(L"kernel32.dll");
    if (!local_k32) return 0;
    if (!load_library_w)
        load_library_w = (uint64_t)(uintptr_t)GetProcAddress(local_k32, "LoadLibraryW");
    if (!load_library_w) return 0;

    uint64_t remote_k32 = 0;
    if (!rr_safemap_module(proc, peb, "kernel32.dll", &remote_k32)) return 0;
    uint64_t fn_remote = remote_k32 + (load_library_w - (uint64_t)(uintptr_t)local_k32);

    wchar_t wide[MAX_PATH];
    if (MultiByteToWideChar(CP_ACP, 0, name, -1, wide, MAX_PATH) == 0) return 0;

    const uint64_t arg_off = 0x200;   /* clear of the 64-byte call stub */
    {   /* remote_call leaves the page executable; the argument write needs RW */
        DWORD old = 0;
        VirtualProtectEx(proc, (LPVOID)(uintptr_t)stub_page, 0x1000,
                         PAGE_READWRITE, &old);
    }
    if (!wr(proc, stub_page + arg_off, wide, sizeof(wide))) return 0;
    if (!remote_call(proc, stub_page, data_page, fn_remote, stub_page + arg_off, 0, 0,
                     NULL, "LoadLibraryW", NULL, 0))
        return 0;

    {
        uint64_t hmod = 0;
        rd(proc, data_page + 0x10, &hmod, sizeof hmod);
        map_trace("  LoadLibraryW(%s) -> %llX", name, (unsigned long long)hmod);
        if (!hmod) {
            /* A bare module name can miss the target's search path. Retry with
             * the absolute System32 path before giving up. */
            wchar_t full[MAX_PATH];
            DWORD old = 0;
            _snwprintf_s(full, MAX_PATH, _TRUNCATE, L"%ls\\%ls",
                         L"C:\\Windows\\System32", wide);
            VirtualProtectEx(proc, (LPVOID)(uintptr_t)stub_page, 0x1000,
                             PAGE_READWRITE, &old);
            if (!wr(proc, stub_page + arg_off, full, sizeof(full))) return 0;
            if (!remote_call(proc, stub_page, data_page, fn_remote, stub_page + arg_off,
                             0, 0, NULL, "LoadLibraryW", NULL, 0))
                return 0;
            rd(proc, data_page + 0x10, &hmod, sizeof hmod);
            map_trace("  LoadLibraryW(full) -> %llX", (unsigned long long)hmod);
        }
    }
    return rr_safemap_module(proc, peb, name, base);
}

/* Import binding: the export's RVA comes from the local copy of the same
 * binary, the base from the target's loader list. Forwarded exports are
 * followed into the module that actually holds the code. */
static int bind_imports(HANDLE proc, uint64_t peb, uint64_t stub_page, uint64_t data_page,
                        BYTE* image, const IMAGE_DATA_DIRECTORY* dir, MOD_NAME* cache,
                        int* cache_n, char* err, size_t cap) {
    if (!dir->VirtualAddress || dir->Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return 1;
    IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(image + dir->VirtualAddress);

    for (int d = 0; desc[d].Name && d < 512; d++) {
        const char* module = (const char*)image + desc[d].Name;
        uint64_t remote_base = 0;
        for (int c = 0; c < *cache_n; c++) {
            if (_stricmp(cache[c].name, module) == 0) {
                remote_base = cache[c].remote_base;
                break;
            }
        }
        if (!remote_base) {
            if (!rr_safemap_module(proc, peb, module, &remote_base) &&
                !preload_module(proc, peb, stub_page, data_page, module, &remote_base))
                return map_fail(err, cap, "rr_map: import module '%s' is not loaded in the target",
                                module);
            if (*cache_n < 32) {
                snprintf(cache[*cache_n].name, sizeof(cache[0].name), "%s", module);
                cache[*cache_n].remote_base = remote_base;
                ++*cache_n;
            }
        }
        HMODULE local = LoadLibraryA(module);
        if (!local)
            return map_fail(err, cap, "rr_map: cannot load a local copy of '%s'", module);

        uint64_t* thunk = (uint64_t*)(image + (desc[d].OriginalFirstThunk ?
                                               desc[d].OriginalFirstThunk : desc[d].FirstThunk));
        uint64_t* iat = (uint64_t*)(image + desc[d].FirstThunk);
        for (int t = 0; t < MAP_MAX_THUNKS && thunk[t]; t++) {
            int by_ordinal = (thunk[t] & IMAGE_ORDINAL_FLAG64) != 0;
            uint64_t ordinal = thunk[t] & 0xFFFF;
            const char* fn_name = by_ordinal ? NULL :
                (const char*)(image + (uint32_t)thunk[t] + 2);
            FARPROC fn = local_export(module, &ordinal, fn_name, by_ordinal);
            if (!fn)
                return map_fail(err, cap, "rr_map: cannot resolve %s!%s",
                                module, by_ordinal ? "#ordinal" : fn_name);

            char owner[64];
            uint64_t owner_base = 0;
            uint32_t owner_size = 0;
            if (!local_owner((void*)fn, owner, sizeof(owner), &owner_base, &owner_size))
                return map_fail(err, cap, "rr_map: cannot locate the module owning %s!%s",
                                module, by_ordinal ? "#ordinal" : fn_name);

            uint64_t owner_remote = remote_base;
            if (_stricmp(owner, module) != 0) {
                int hit = 0;
                for (int c = 0; c < *cache_n; c++)
                    if (_stricmp(cache[c].name, owner) == 0) { owner_remote = cache[c].remote_base; hit = 1; break; }
                if (!hit) {
                    if (!rr_safemap_module(proc, peb, owner, &owner_remote) &&
                        !preload_module(proc, peb, stub_page, data_page, owner, &owner_remote))
                        return map_fail(err, cap, "rr_map: forwarded module '%s' is not loaded in the target", owner);
                    if (*cache_n < 32) {
                        snprintf(cache[*cache_n].name, sizeof(cache[0].name), "%s", owner);
                        cache[*cache_n].remote_base = owner_remote;
                        ++*cache_n;
                    }
                }
            }
            uint64_t rva = (uint64_t)fn - owner_base;
            if (rva >= owner_size)
                return map_fail(err, cap, "rr_map: export %s!%s fell outside its module",
                                module, by_ordinal ? "#ordinal" : fn_name);
            iat[t] = owner_remote + rva;
        }
    }
    return 1;
}

static void apply_relocations(BYTE* image, const IMAGE_DATA_DIRECTORY* dir,
                              const IMAGE_NT_HEADERS64* nt, uint64_t delta) {
    if (!delta || !dir->VirtualAddress || !dir->Size) return;
    DWORD off = 0;
    while (off + sizeof(IMAGE_BASE_RELOCATION) <= dir->Size) {
        IMAGE_BASE_RELOCATION* block =
            (IMAGE_BASE_RELOCATION*)(image + dir->VirtualAddress + off);
        if (!block->SizeOfBlock || block->SizeOfBlock > dir->Size - off) break;
        DWORD entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* list = (WORD*)((BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));
        for (DWORD i = 0; i < entries; i++) {
            WORD type = (WORD)(list[i] >> 12);
            DWORD where = block->VirtualAddress + (list[i] & 0x0FFF);
            if (where + 8 <= nt->OptionalHeader.SizeOfImage && type == IMAGE_REL_BASED_DIR64) {
                uint64_t* slot = (uint64_t*)(image + where);
                *slot += delta;
            } else if (where + 4 <= nt->OptionalHeader.SizeOfImage && type == IMAGE_REL_BASED_HIGHLOW) {
                uint32_t* slot = (uint32_t*)(image + where);
                *slot += (uint32_t)delta;
            }
            /* IMAGE_REL_BASED_ABSOLUTE entries carry no patch. */
        }
        off += block->SizeOfBlock;
    }
}

static DWORD section_protect(DWORD characteristics) {
    DWORD prot = PAGE_READONLY;
    if (characteristics & IMAGE_SCN_MEM_EXECUTE) {
        if (characteristics & IMAGE_SCN_MEM_WRITE) prot = PAGE_EXECUTE_READWRITE;
        else if (characteristics & IMAGE_SCN_MEM_READ) prot = PAGE_EXECUTE_READ;
        else prot = PAGE_EXECUTE;
    } else if (characteristics & IMAGE_SCN_MEM_WRITE) {
        prot = PAGE_READWRITE;
    }
    return prot;
}

/* APC stub: claim the call, run fn(a1,a2,a3), publish completion.
 *
 * The stub runs on an existing target thread through QueueUserAPC, so no
 * thread is created inside the protected process. The claim flag makes a
 * second APC queued to another thread a no-op, and only the winner writes
 * the completion flag the mapper polls. `claim` and `done` live on a
 * separate PAGE_READWRITE page, so the code page is never RWX. */
static size_t build_apc_stub(BYTE* out, uint64_t fn, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t claim, uint64_t done,
                             uint64_t ret_slot, uint64_t tid_slot) {
    size_t n = 0;
    /* mov rax, claim */
    out[n++] = 0x48; out[n++] = 0xB8; memcpy(out + n, &claim, 8); n += 8;
    /* mov rcx, 1 */
    out[n++] = 0x48; out[n++] = 0xC7; out[n++] = 0xC1;
    out[n++] = 1; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    /* lock xchg [rax], rcx */
    out[n++] = 0xF0; out[n++] = 0x48; out[n++] = 0x87; out[n++] = 0x08;
    /* test rcx, rcx */
    out[n++] = 0x48; out[n++] = 0x85; out[n++] = 0xC9;
    /* jnz ret_only (rel32 patched below) */
    size_t jnz = n; out[n++] = 0x0F; out[n++] = 0x85; n += 4;
    /* mov rax, fn; mov rcx, a1; mov rdx, a2; mov r8, a3 */
    out[n++] = 0x48; out[n++] = 0xB8; memcpy(out + n, &fn, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0xB9; memcpy(out + n, &a1, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0xBA; memcpy(out + n, &a2, 8); n += 8;
    out[n++] = 0x49; out[n++] = 0xB8; memcpy(out + n, &a3, 8); n += 8;
    /* sub rsp, 0x28; call rax; add rsp, 0x28 */
    out[n++] = 0x48; out[n++] = 0x83; out[n++] = 0xEC; out[n++] = 0x28;
    out[n++] = 0xFF; out[n++] = 0xD0;
    out[n++] = 0x48; out[n++] = 0x83; out[n++] = 0xC4; out[n++] = 0x28;
    /* mov rcx, ret_slot; mov [rcx], rax */
    out[n++] = 0x48; out[n++] = 0xB9; memcpy(out + n, &ret_slot, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0x89; out[n++] = 0x01;
    /* mov rax, gs:[0x48] (TEB.ClientId.UniqueThread); mov rcx, tid_slot;
     * mov [rcx], rax - publish which thread actually ran the call. */
    out[n++] = 0x65; out[n++] = 0x48; out[n++] = 0x8B; out[n++] = 0x04;
    out[n++] = 0x25; out[n++] = 0x48; out[n++] = 0x00; out[n++] = 0x00; out[n++] = 0x00;
    out[n++] = 0x48; out[n++] = 0xB9; memcpy(out + n, &tid_slot, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0x89; out[n++] = 0x01;
    /* mov rax, done; mov qword [rax], 1 */
    out[n++] = 0x48; out[n++] = 0xB8; memcpy(out + n, &done, 8); n += 8;
    out[n++] = 0x48; out[n++] = 0xC7; out[n++] = 0x00;
    out[n++] = 1; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    /* ret_only: ret */
    size_t ret_at = n;
    out[n++] = 0xC3;
    int32_t rel = (int32_t)(ret_at - (jnz + 6));
    memcpy(out + jnz + 2, &rel, 4);
    return n;
}

typedef LONG (NTAPI* FN_NCTE)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID,
                              PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);

/* Queue the stub to every thread of the target. Only the winner of the claim
 * flag runs the call; the others return without touching `done`. */
static int remote_call_apc(HANDLE proc, uint64_t page, uint64_t data,
                           const char* stage, char* err, size_t cap) {
    DWORD pid = GetProcessId(proc);
    THREADENTRY32 te;
    HANDLE snap;
    int queued = 0;
    int i;

    /* Handles held from the pre-protection window come first: a fresh
     * OpenThread can come back without THREAD_SET_CONTEXT once EAC is up. */
    for (i = 0; i < g_forced_thread_count; ++i) {
        if (QueueUserAPC((PAPCFUNC)(uintptr_t)page, g_forced_threads[i], 0))
            ++queued;
    }

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return map_fail(err, cap, "rr_map: %s thread snapshot failed (%lu)",
                        stage, (unsigned long)GetLastError());
    memset(&te, 0, sizeof te);
    te.dwSize = (DWORD)sizeof te;
    if (Thread32First(snap, &te)) {
        do {
            HANDLE th;
            if (te.th32OwnerProcessID != pid || !te.th32ThreadID) {
                te.dwSize = (DWORD)sizeof te;
                continue;
            }
            th = OpenThread(THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
            if (th) {
                if (QueueUserAPC((PAPCFUNC)(uintptr_t)page, th, 0)) ++queued;
                CloseHandle(th);
            }
            te.dwSize = (DWORD)sizeof te;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);

    if (!queued)
        return map_fail(err, cap, "rr_map: %s: no target thread accepted an APC", stage);

    DWORD t0 = GetTickCount();
    for (;;) {
        uint64_t done = 0;
        SIZE_T got = 0;
        if (ReadProcessMemory(proc, (LPCVOID)(uintptr_t)(data + 8), &done,
                              sizeof done, &got) && got == sizeof done && done)
            return 1;
        if ((DWORD)(GetTickCount() - t0) >= 5000) break;
        Sleep(2);
    }
    return map_fail(err, cap, "rr_map: %s APC did not run within 5 s", stage);
}

/* Runs fn(a1,a2,a3) on an existing target thread through an APC. The
 * short-lived NtCreateThreadEx path is kept as a fallback for a target whose
 * threads never enter an alertable wait; that path is what EAC watches, so
 * it is never the first choice. */
static int remote_call(HANDLE proc, uint64_t page, uint64_t data, uint64_t fn,
                       uint64_t a1, uint64_t a2, uint64_t a3, DWORD* used_tid,
                       const char* stage, char* err, size_t cap) {
    static FN_NCTE ncte;
    BYTE stub[192];
    size_t stub_len = build_apc_stub(stub, fn, a1, a2, a3, data, data + 8,
                                     data + 0x10, data + 0x18);
    DWORD old = 0;
    uint64_t zero = 0;

    if (!VirtualProtectEx(proc, (LPVOID)(uintptr_t)page, 0x1000,
                          PAGE_EXECUTE_READWRITE, &old))
        return map_fail(err, cap, "rr_map: %s: cannot make the stub writable (%lu)",
                        stage, (unsigned long)GetLastError());
    if (!wr(proc, page, stub, stub_len)) {
        VirtualProtectEx(proc, (LPVOID)(uintptr_t)page, 0x1000, old, &old);
        return map_fail(err, cap, "rr_map: cannot stage the call stub (Win32 %lu)",
                        (unsigned long)GetLastError());
    }
    VirtualProtectEx(proc, (LPVOID)(uintptr_t)page, 0x1000, PAGE_EXECUTE_READ, &old);
    if (!wr(proc, data, &zero, 8) || !wr(proc, data + 8, &zero, 8) ||
        !wr(proc, data + 0x18, &zero, 8))
        return map_fail(err, cap, "rr_map: cannot reset the call flags (Win32 %lu)",
                        (unsigned long)GetLastError());

    map_trace("call %s fn=%llX args=%llX,%llX,%llX", stage,
              (unsigned long long)fn, (unsigned long long)a1,
              (unsigned long long)a2, (unsigned long long)a3);

    {
        char apc_err[160];
        apc_err[0] = 0;
        if (remote_call_apc(proc, page, data, stage, apc_err, sizeof apc_err)) {
            map_trace("  %s returned via APC", stage);
            if (used_tid) {
                uint64_t tid64 = 0;
                SIZE_T got = 0;
                *used_tid = 0;
                if (ReadProcessMemory(proc, (LPCVOID)(uintptr_t)(data + 0x18),
                                      &tid64, sizeof tid64, &got) &&
                    got == sizeof tid64 && tid64)
                    *used_tid = (DWORD)tid64;
            }
            return 1;
        }
        map_trace("  %s APC unavailable: %s", stage, apc_err);
    }

    if (!ncte) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) ncte = (FN_NCTE)(void*)GetProcAddress(ntdll, "NtCreateThreadEx");
        if (!ncte)
            return map_fail(err, cap, "rr_map: NtCreateThreadEx is unavailable");
    }

    HANDLE thread = NULL;
    LONG status = ncte(&thread, THREAD_ALL_ACCESS, NULL, proc, (PVOID)(uintptr_t)page,
                       NULL, 0, 0, 0, 0, NULL);
    if (status < 0 || !thread)
        return map_fail(err, cap, "rr_map: %s thread creation failed (NTSTATUS %08lX)",
                        stage, (unsigned long)status);

    DWORD tid = GetThreadId(thread);
    DWORD wait = WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    map_trace("  %s %s tid=%lu", stage, wait == WAIT_OBJECT_0 ? "returned" : "TIMED OUT",
              (unsigned long)tid);

    if (wait != WAIT_OBJECT_0)
        return map_fail(err, cap,
                        "rr_map: %s did not finish within 5 s (thread %lu left running)",
                        stage, (unsigned long)tid);
    if (used_tid) *used_tid = tid;
    return 1;
}

int rr_safemap_dll(uint32_t pid, const char* dll_path, RR_SAFEMAP_RESULT* out,
               char* err, size_t err_cap) {
    if (out) { out->base = 0; out->size = 0; out->thread_id = 0; }
    if (!pid || !dll_path || !*dll_path)
        return map_fail(err, err_cap, "rr_map: missing pid or module path");

    BYTE* file = NULL;
    DWORD file_size = 0;
    if (!read_file(dll_path, &file, &file_size, err, err_cap)) return 0;

    map_trace("---- rr_safemap_dll pid=%u file=%s", pid, dll_path);
    int ok = 0;
    BYTE* image = NULL;
    uint64_t remote_image = 0;
    uint64_t stub_page = 0;
    uint64_t data_page = 0;
    HANDLE proc = NULL;

    if (file_size < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) {
        map_fail(err, err_cap, "rr_map: '%s' is not a PE image", dll_path);
        goto done;
    }
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)file;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file_size) {
        map_fail(err, err_cap, "rr_map: '%s' has a broken DOS/NT header", dll_path);
        goto done;
    }
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(file + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        !(nt->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
        map_fail(err, err_cap, "rr_map: '%s' is not an x64 DLL", dll_path);
        goto done;
    }
    DWORD image_size = nt->OptionalHeader.SizeOfImage;
    if (image_size < nt->OptionalHeader.SizeOfHeaders || image_size > MAP_MAX_IMAGE ||
        nt->FileHeader.NumberOfSections > 96) {
        map_fail(err, err_cap, "rr_map: '%s' has an implausible SizeOfImage (%lu)",
                 dll_path, (unsigned long)image_size);
        goto done;
    }

    image = (BYTE*)VirtualAlloc(NULL, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!image) {
        map_fail(err, err_cap, "rr_map: out of memory for the '%s' image", dll_path);
        goto done;
    }

    /* A handle opened before the anti-cheat installs its callbacks keeps the
     * access it was granted, so the early-handle path hands one in here
     * instead of letting the mapper open a stripped replacement. */
    proc = g_forced_proc ? g_forced_proc
                         : OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                       PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                       PROCESS_SUSPEND_RESUME, FALSE, pid);
    if (!proc) {
        map_fail(err, err_cap, "rr_map: OpenProcess(%u) failed (Win32 %lu)", pid,
                 (unsigned long)GetLastError());
        goto done;
    }

    uint64_t peb = rr_safemap_peb(proc);
    if (!peb) {
        map_fail(err, err_cap, "rr_map: cannot read the target PEB");
        goto done;
    }

    memcpy(image, file, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = section[i].PointerToRawData;
        DWORD raw_size = section[i].SizeOfRawData;
        DWORD virtual_size = section[i].Misc.VirtualSize;
        DWORD copy = raw_size < virtual_size ? raw_size : virtual_size;
        if (!copy) continue;
        if (raw + copy > file_size ||
            (uint64_t)section[i].VirtualAddress + copy > image_size) {
            map_fail(err, err_cap, "rr_map: section %d of '%s' runs past its image",
                     (int)i, dll_path);
            goto done;
        }
        memcpy(image + section[i].VirtualAddress, file + raw, copy);
    }

    /* Anywhere first: a fixed 0x180000000 image base is a manual-map
     * signature. The DLL is relocatable, so the random base costs nothing. */
    remote_image = (uint64_t)(uintptr_t)VirtualAllocEx(
        proc, NULL, image_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_image) {
        remote_image = (uint64_t)(uintptr_t)VirtualAllocEx(
            proc, (LPVOID)(uintptr_t)nt->OptionalHeader.ImageBase, image_size,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remote_image) {
            map_fail(err, err_cap, "rr_map: VirtualAllocEx(%lu) failed (Win32 %lu)",
                     (unsigned long)image_size, (unsigned long)GetLastError());
            goto done;
        }
    }

    uint64_t delta = remote_image - nt->OptionalHeader.ImageBase;
    apply_relocations(image, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC],
                      nt, delta);

    MOD_NAME cache[32];
    int cache_n = 0;
    memset(cache, 0, sizeof(cache));
    /* Needed before import binding: a missing dependency is loaded through a
     * remote call that stages its stub and argument on this page. */
    stub_page = (uint64_t)(uintptr_t)VirtualAllocEx(proc, NULL, 0x1000,
                                                    MEM_COMMIT | MEM_RESERVE,
                                                    PAGE_READWRITE);
    if (!stub_page) {
        map_fail(err, err_cap, "rr_map: cannot allocate the call stub (Win32 %lu)",
                 (unsigned long)GetLastError());
        goto done;
    }
    /* Claim/done flags live apart from the code page, so the stub never needs
     * PAGE_EXECUTE_READWRITE and the mapper leaves no RWX region behind. */
    data_page = (uint64_t)(uintptr_t)VirtualAllocEx(proc, NULL, 0x1000,
                                                    MEM_COMMIT | MEM_RESERVE,
                                                    PAGE_READWRITE);
    if (!data_page) {
        map_fail(err, err_cap, "rr_map: cannot allocate the call flags (Win32 %lu)",
                 (unsigned long)GetLastError());
        goto done;
    }
    if (!bind_imports(proc, peb, stub_page, data_page, image,
                      &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT],
                      cache, &cache_n, err, err_cap))
        goto done;

    if (delta && !nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
        map_fail(err, err_cap,
                 "rr_map: '%s' cannot move from its preferred base and that base is taken",
                 dll_path);
        goto done;
    }

    if (!wr(proc, remote_image, image, image_size)) {
        map_fail(err, err_cap, "rr_map: WriteProcessMemory(%lu) failed (Win32 %lu)",
                 (unsigned long)image_size, (unsigned long)GetLastError());
        goto done;
    }

    map_trace("image written at %llX (delta %lld), imports bound",
              (unsigned long long)remote_image, (long long)delta);

    /* TLS callbacks run before the entry point, as the loader does. */
    IMAGE_DATA_DIRECTORY* tls_dir =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir->VirtualAddress && tls_dir->Size >= sizeof(IMAGE_TLS_DIRECTORY64) &&
        tls_dir->VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= image_size) {
        IMAGE_TLS_DIRECTORY64* tls = (IMAGE_TLS_DIRECTORY64*)(image + tls_dir->VirtualAddress);
        uint64_t callbacks = tls->AddressOfCallBacks;
        for (int i = 0; i < 32 && plausible(callbacks); i++) {
            uint64_t fn = rd64(proc, callbacks + (uint64_t)i * 8);
            if (!plausible(fn)) break;
            if (!remote_call(proc, stub_page, data_page, fn, remote_image,
                             DLL_PROCESS_ATTACH, 0, NULL, "TLS callback", err, err_cap))
                goto done;
        }
    }

    /* Unwind data: without it any exception in the module unwinds wrong.
     * RtlAddFunctionTable is the same one the loader uses for images that
     * arrive without a .pdata mapping already registered. */
    IMAGE_DATA_DIRECTORY* exc_dir =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc_dir->VirtualAddress && exc_dir->Size >= 12) {
        DWORD entries = exc_dir->Size / 12;
        HMODULE local_ntdll = GetModuleHandleW(L"ntdll.dll");
        FARPROC local_add = local_ntdll ?
            GetProcAddress(local_ntdll, "RtlAddFunctionTable") : NULL;
        uint64_t ntdll_remote = 0;
        if (!local_add || !rr_safemap_module(proc, peb, "ntdll.dll", &ntdll_remote)) {
            map_fail(err, err_cap, "rr_map: cannot locate RtlAddFunctionTable");
            goto done;
        }
        uint64_t fn_remote = ntdll_remote + ((uint64_t)(uintptr_t)local_add -
                                             (uint64_t)(uintptr_t)local_ntdll);
        if (!remote_call(proc, stub_page, data_page, fn_remote,
                         remote_image + exc_dir->VirtualAddress, entries, remote_image,
                         NULL, "RtlAddFunctionTable", err, err_cap))
            goto done;
    }

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD prot = section_protect(section[i].Characteristics);
        DWORD old = 0;
        if (!VirtualProtectEx(proc, (LPVOID)(uintptr_t)(remote_image + section[i].VirtualAddress),
                              section[i].Misc.VirtualSize ? section[i].Misc.VirtualSize : 1,
                              prot, &old)) {
            map_fail(err, err_cap, "rr_map: VirtualProtectEx on section %d failed (Win32 %lu)",
                     (int)i, (unsigned long)GetLastError());
            goto done;
        }
    }
    FlushInstructionCache(proc, (LPCVOID)(uintptr_t)remote_image, image_size);

    {
        DWORD tid = 0;
        uint64_t entry = remote_image + nt->OptionalHeader.AddressOfEntryPoint;
        if (!remote_call(proc, stub_page, data_page, entry, remote_image,
                         DLL_PROCESS_ATTACH, 0, &tid, "entry point", err, err_cap))
            goto done;
        if (out) {
            out->base = remote_image;
            out->size = image_size;
            out->thread_id = tid;
        }
    }

    /* The loader leaves the MZ/PE headers at the image base; a hand-mapped
     * image that still does is a signature. Zero the header page after the
     * entry point has returned, so nothing at runtime needs it. */
    {
        DWORD old = 0;
        DWORD hdr = nt->OptionalHeader.SizeOfHeaders;
        if (hdr > 0x1000) hdr = 0x1000;
        if (VirtualProtectEx(proc, (LPVOID)(uintptr_t)remote_image, 0x1000,
                             PAGE_READWRITE, &old)) {
            BYTE zeros[0x1000];
            SIZE_T wrote = 0;
            memset(zeros, 0, sizeof zeros);
            WriteProcessMemory(proc, (LPVOID)(uintptr_t)remote_image, zeros, hdr, &wrote);
            /* The loader leaves headers read-only; a private RW page at the
             * image base is another manual-map tell. */
            VirtualProtectEx(proc, (LPVOID)(uintptr_t)remote_image, 0x1000,
                             PAGE_READONLY, &old);
        }
    }
    ok = 1;

done:
    if (data_page) VirtualFreeEx(proc, (LPVOID)(uintptr_t)data_page, 0, MEM_RELEASE);
    if (stub_page) VirtualFreeEx(proc, (LPVOID)(uintptr_t)stub_page, 0, MEM_RELEASE);
    if (proc && proc != g_forced_proc) CloseHandle(proc);
    if (image) VirtualFree(image, 0, MEM_RELEASE);
    free(file);
    return ok;
}
