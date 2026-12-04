/* rr_harden_test.c - test-only harness, not part of any shipped artifact.
 *
 * Maps the real payload into a throwaway child process through rr_safemap.c
 * (the APC path, no driver and no process handle restrictions), then inspects
 * the child's address space: the header page must be gone, every section must
 * carry the protection its characteristics ask for, and the entry-point code
 * must still be intact.
 *
 * Run: rr_harden_test.exe [path\to\rr_int.dll]
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "rr_safemap.h"

static int read_remote(HANDLE p, uint64_t a, void* out, size_t n) {
    SIZE_T got = 0;
    if (!ReadProcessMemory(p, (LPCVOID)(uintptr_t)a, out, n, &got)) return 0;
    return got == n;
}

static DWORD entry_rva(const char* path) {
    FILE* f = fopen(path, "rb");
    unsigned char buf[0x1000];
    DWORD e, opt, entry = 0;
    size_t got;
    if (!f) return 0;
    got = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (got < 0x40 || buf[0] != 'M' || buf[1] != 'Z') return 0;
    e = *(DWORD*)(buf + 0x3c);
    if (e + 0x2c > got) return 0;
    if (*(DWORD*)(buf + e) != 0x00004550) return 0;
    opt = e + 24;
    if (*(WORD*)(buf + opt) != 0x20B) return 0;
    entry = *(DWORD*)(buf + opt + 16);
    return entry;
}

static const char* prot_name(DWORD p) {
    switch (p & 0xff) {
    case PAGE_NOACCESS: return "NOACCESS";
    case PAGE_READONLY: return "R";
    case PAGE_READWRITE: return "RW";
    case PAGE_WRITECOPY: return "WC";
    case PAGE_EXECUTE: return "X";
    case PAGE_EXECUTE_READ: return "RX";
    case PAGE_EXECUTE_READWRITE: return "RWX";
    case PAGE_EXECUTE_WRITECOPY: return "XWC";
    default: return "?";
    }
}

static int inspect(uint32_t pid, uint64_t base, uint32_t size, DWORD entry) {
    HANDLE p;
    unsigned char hdr[16], code[16];
    int hdr_nz = -1, code_nz = -1;
    uint64_t a;
    int rx = 0, rw = 0, ro = 0, bad = 0, regions = 0;
    int text_ok = 0, data_ok = 0, hdr_ok = 0;

    p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!p) { printf("inspect: OpenProcess failed (%lu)\n", GetLastError()); return 0; }

    if (read_remote(p, base, hdr, sizeof hdr)) {
        size_t i;
        hdr_nz = 0;
        for (i = 0; i < sizeof hdr; ++i) if (hdr[i]) ++hdr_nz;
    }
    if (entry && read_remote(p, base + entry, code, sizeof code)) {
        size_t i;
        code_nz = 0;
        for (i = 0; i < sizeof code; ++i) if (code[i]) ++code_nz;
    }

    printf("inspect: base=0x%llX size=0x%X entry=0x%X\n",
           (unsigned long long)base, size, entry);
    printf("inspect: header[0..15] nz=%d  entry[0..15] nz=%d\n", hdr_nz, code_nz);

    a = base;
    while (a < base + size) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T q = VirtualQueryEx(p, (LPCVOID)(uintptr_t)a, &mbi, sizeof mbi);
        uint64_t rbase, rsize, off;
        DWORD pr;
        if (q != sizeof mbi) break;
        rbase = (uint64_t)(uintptr_t)mbi.BaseAddress;
        rsize = (uint64_t)mbi.RegionSize;
        pr = mbi.Protect;
        if (rbase + rsize <= a) break;
        off = rbase - base;
        ++regions;
        printf("  region off=0x%06llX span=0x%06llX prot=%-6s state=%s\n",
               (unsigned long long)off, (unsigned long long)rsize,
               mbi.State == MEM_COMMIT ? prot_name(pr) : "---",
               mbi.State == MEM_COMMIT ? "commit" : (mbi.State == MEM_RESERVE ? "reserve" : "free"));
        if (mbi.State == MEM_COMMIT) {
            if (off == 0 && (pr & 0xff) == PAGE_READONLY) hdr_ok = 1;
            if (off == 0x1000 && (pr & 0xff) == PAGE_EXECUTE_READ) text_ok = 1;
            if (off == 0x83000 && (pr & 0xff) == PAGE_READWRITE) data_ok = 1;
            if ((pr & 0xff) == PAGE_EXECUTE_READ) ++rx;
            else if ((pr & 0xff) == PAGE_READWRITE) ++rw;
            else if ((pr & 0xff) == PAGE_READONLY) ++ro;
            if ((pr & 0xff) == PAGE_EXECUTE_READWRITE ||
                (pr & 0xff) == PAGE_EXECUTE_WRITECOPY) ++bad;
        }
        if (rbase + rsize <= a) break;
        a = rbase + rsize;
    }

    CloseHandle(p);

    printf("inspect: regions=%d rx=%d rw=%d ro=%d rwx=%d\n", regions, rx, rw, ro, bad);
    printf("inspect: header_zero=%d text_rx=%d data_rw=%d entry_code=%d\n",
           hdr_nz == 0, text_ok, data_ok, code_nz > 0);

    if (hdr_nz != 0) printf("FAIL: header page still starts with a PE signature\n");
    if (!text_ok)    printf("FAIL: .text is not PAGE_EXECUTE_READ\n");
    if (!data_ok)    printf("FAIL: .data is not PAGE_READWRITE\n");
    if (code_nz <= 0) printf("FAIL: entry-point bytes were wiped\n");
    if (bad)         printf("FAIL: image still contains an RWX region\n");

    return hdr_nz == 0 && text_ok && data_ok && code_nz > 0 && bad == 0;
}

int main(int argc, char** argv) {
    char self[MAX_PATH * 2];
    char cmd[MAX_PATH * 2 + 32];
    char dll[MAX_PATH * 2];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    RR_SAFEMAP_RESULT res;
    char err[512];
    DWORD entry;
    int ok;

    if (argc > 1 && !_stricmp(argv[1], "--child")) {
        /* Alertable wait: the mapper's APC lands on this thread, which is the
         * delivery path the game uses. */
        for (;;) SleepEx(60000, TRUE);
        return 0;
    }

    if (argc > 1) {
        snprintf(dll, sizeof dll, "%s", argv[1]);
    } else {
        GetModuleFileNameA(NULL, dll, sizeof dll);
        {
            char* slash = strrchr(dll, '\\');
            if (slash) *(slash + 1) = 0;
        }
        strncat(dll, "rr_int.dll", sizeof(dll) - strlen(dll) - 1);
    }
    if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) {
        printf("FAIL: payload not found: %s\n", dll);
        return 2;
    }

    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" --child", self);

    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("FAIL: CreateProcess (%lu)\n", GetLastError());
        return 2;
    }
    Sleep(300);

    memset(&res, 0, sizeof res);
    memset(err, 0, sizeof err);
    printf("map: %s -> child pid %lu (APC, no driver)\n", dll, (unsigned long)pi.dwProcessId);
    if (!rr_safemap_dll(pi.dwProcessId, dll, &res, err, sizeof err)) {
        printf("map: FAILED: %s\n", err);
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 3;
    }
    printf("map: base=0x%llX size=0x%X entry-tid=%lu\n",
           (unsigned long long)res.base, res.size, (unsigned long)res.thread_id);

    entry = entry_rva(dll);
    ok = inspect(pi.dwProcessId, res.base, res.size, entry);

    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("%s\n", ok ? "HARDEN_OK" : "HARDEN_FAIL");
    return ok ? 0 : 1;
}
