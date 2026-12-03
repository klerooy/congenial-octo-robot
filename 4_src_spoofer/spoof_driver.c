/* spoof_driver.c - self-contained driver bring-up.
 *
 * The spoofer carries its kernel driver and the mapper it was tested with as
 * RCDATA resources.  kd2 maps the file named kernel-mode.sys from its own
 * directory, so the loader extracts both into %ProgramData%\RRSpoof\map and
 * runs kd2 --auto there.  The mapping is pool-backed: no service, no INF, no
 * PsLoadedModuleList entry and no test-signing.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define RES_DRIVER 1
#define RES_MAPPER 2

static int extract_res(int id, const char* path) {
    HRSRC r = FindResourceA(NULL, MAKEINTRESOURCEA(id), RT_RCDATA);
    HGLOBAL g;
    void* p;
    DWORD n;
    int ok;
    if (!r) return 0;
    n = SizeofResource(NULL, r);
    if (!n || n > (32u << 20)) return 0;
    g = LoadResource(NULL, r);
    if (!g) return 0;
    p = LockResource(g);
    if (!p) return 0;
    ok = sp_file_write(path, p, n);
    return ok;
}

static void defender_exclusion(const char* dir, int verbose) {
    char cmd[1400];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char tmp[MAX_PATH] = "";
    DWORD n = GetEnvironmentVariableA("TEMP", tmp, sizeof tmp);
    (void)n;
    _snprintf_s(cmd, sizeof cmd, _TRUNCATE,
                "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden "
                "-Command \"try{Add-MpPreference -ExclusionPath '%s' -ErrorAction Stop;"
                "Add-MpPreference -ExclusionProcess 'kd2.exe' -ErrorAction SilentlyContinue;",
                dir);
    if (tmp[0])
        _snprintf_s(cmd + strlen(cmd), sizeof cmd - strlen(cmd), _TRUNCATE,
                    "Add-MpPreference -ExclusionPath '%s' -ErrorAction SilentlyContinue;",
                    tmp);
    _snprintf_s(cmd + strlen(cmd), sizeof cmd - strlen(cmd), _TRUNCATE,
                "exit 0}catch{exit 1}\"");
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &si, &pi)) {
        if (verbose) sp_log(SP_LOG_DEBUG, "driver: exclusion helper did not start");
        return;
    }
    WaitForSingleObject(pi.hProcess, 20000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (verbose) sp_log(SP_LOG_INFO, "driver: defender exclusion attempted");
}

static int run_mapper(const char* dir, int verbose) {
    char cmd[MAX_PATH * 2];
    char log[MAX_PATH * 2];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa;
    HANDLE out;
    DWORD wait;

    _snprintf_s(log, sizeof log, _TRUNCATE, "%s\\kd2.log", dir);
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    out = CreateFileA(log, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                      FILE_ATTRIBUTE_NORMAL, NULL);

    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW | (out != INVALID_HANDLE_VALUE ? STARTF_USESTDHANDLES : 0);
    si.wShowWindow = SW_HIDE;
    if (out != INVALID_HANDLE_VALUE) {
        si.hStdOutput = out;
        si.hStdError = out;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    }
    _snprintf_s(cmd, sizeof cmd, _TRUNCATE, "\"%s\\kd2.exe\" --auto", dir);
    if (verbose)
        sp_log(SP_LOG_INFO, "driver: %s (cwd %s)", cmd, dir);
    if (!CreateProcessA(NULL, cmd, NULL, NULL,
                        out != INVALID_HANDLE_VALUE, CREATE_NO_WINDOW,
                        NULL, dir, &si, &pi)) {
        sp_log(SP_LOG_ERR, "driver: cannot start kd2 (%lu)", GetLastError());
        if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
        return 0;
    }
    wait = WaitForSingleObject(pi.hProcess, 90000);
    CloseHandle(pi.hThread);
    {
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        if (wait != WAIT_OBJECT_0) {
            sp_log(SP_LOG_ERR, "driver: kd2 timed out");
            if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
            return 0;
        }
        if (verbose || code != 0) {
            char* text = NULL;
            size_t len = 0;
            if (sp_file_read(log, (void**)&text, &len) && len) {
                size_t start = len > 1200 ? len - 1200 : 0;
                sp_log(code ? SP_LOG_ERR : SP_LOG_INFO, "driver: kd2 exit %lu",
                       (unsigned long)code);
                sp_log(code ? SP_LOG_ERR : SP_LOG_DEBUG, "driver: %s",
                       (char*)text + start);
                free(text);
            } else if (code) {
                sp_log(SP_LOG_ERR, "driver: kd2 exit %lu (no log)", (unsigned long)code);
            }
        }
    }
    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    return 1;
}

int sp_driver_ready(void) {
    SP_REP rep;
    return sp_chan_probe(600, &rep) && rep.status >= 0 && rep.reserved == SP_PROTO;
}

int sp_driver_load(const char* exe_dir, int verbose) {
    char dir[MAX_PATH], sys[MAX_PATH], kd2[MAX_PATH], cfg[MAX_PATH];
    int i;
    SP_REP rep;

    if (sp_driver_ready()) {
        if (verbose) sp_log(SP_LOG_INFO, "driver: already running");
        return 1;
    }

    {
        char* base = sp_progdata_path("map");
        if (!base) return 0;
        strcpy_s(dir, sizeof dir, base);
        free(base);
    }
    if (!sp_mkdir(dir)) {
        sp_log(SP_LOG_ERR, "driver: cannot create %s (%lu)", dir, GetLastError());
        return 0;
    }
    defender_exclusion(dir, verbose);
    _snprintf_s(sys, sizeof sys, _TRUNCATE, "%s\\kernel-mode.sys", dir);
    _snprintf_s(kd2, sizeof kd2, _TRUNCATE, "%s\\kd2.exe", dir);
    _snprintf_s(cfg, sizeof cfg, _TRUNCATE, "%s\\kd2.cfg", dir);

    if (!extract_res(RES_DRIVER, sys)) {
        /* Developer build without resources: look beside the executable. */
        char beside[MAX_PATH];
        void* data = NULL;
        size_t n = 0;
        _snprintf_s(beside, sizeof beside, _TRUNCATE, "%s\\spoof_drv.sys", exe_dir);
        if (!sp_file_read(beside, &data, &n)) {
            sp_log(SP_LOG_ERR, "driver: embedded image missing and %s not readable", beside);
            return 0;
        }
        if (!sp_file_write(sys, data, n)) {
            free(data);
            sp_log(SP_LOG_ERR, "driver: cannot stage embedded image");
            return 0;
        }
        free(data);
    }
    if (!extract_res(RES_MAPPER, kd2)) {
        char beside[MAX_PATH];
        _snprintf_s(beside, sizeof beside, _TRUNCATE, "%s\\kd2.exe", exe_dir);
        if (!sp_exists(beside)) {
            sp_log(SP_LOG_ERR, "driver: mapper missing (expected kd2.exe beside the spoofer)");
            return 0;
        }
        CopyFileA(beside, kd2, FALSE);
    }
    sp_file_write(cfg, "cleanup=1\r\n", 11);

    if (!run_mapper(dir, verbose)) return 0;
    for (i = 0; i < 30; ++i) {
        if (sp_chan_probe(500, &rep)) {
            if (rep.status >= 0 && rep.reserved == SP_PROTO) {
                sp_log(SP_LOG_OK, "driver: up (generation %llu)",
                       (unsigned long long)rep.hits);
                return 1;
            }
            if (rep.status >= 0 && rep.reserved != SP_PROTO) {
                sp_log(SP_LOG_ERR,
                       "driver: the mapped image speaks protocol 0x%08X, this "
                       "build needs 0x%08X; reboot to replace it",
                       (unsigned)rep.reserved, (unsigned)SP_PROTO);
                return 0;
            }
        }
        Sleep(200);
    }
    sp_log(SP_LOG_ERR, "driver: mapped but the channel did not answer");
    return 0;
}

void sp_driver_unload_hint(void) {
    SP_REP rep;
    if (sp_chan_ping(300, &rep)) sp_chan_stop();
}
