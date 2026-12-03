/* spoof_autostart.c - re-apply the identity at logon.
 *
 * The driver is pool-mapped through kd2, so it does not survive a reboot and
 * neither does the SMBIOS/disk/TPM rewrite.  Without a logon pass the machine
 * boots back to its real serials while the registry mirrors still carry the
 * spoofed strings - exactly the half-spoofed state the engine now refuses to
 * build.  The task runs the same `cycle` command a reboot requires, in the
 * user's own elevated context so HKCU writes land in the right hive.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>

#define SP_TASK_NAME "RRSpoofLogon"

static int run_wait(const char* cmdline, unsigned timeout_ms) {
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    DWORD wait;

    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    if (!CreateProcessA(NULL, (char*)cmdline, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        sp_log(SP_LOG_ERR, "autostart: CreateProcess failed (%lu)", GetLastError());
        return -1;
    }
    wait = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wait != WAIT_OBJECT_0) {
        sp_log(SP_LOG_ERR, "autostart: schtasks timed out");
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return -1;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int sp_autostart_set(int remove, const char* exe_path) {
    char cmd[1400];

    if (!sp_is_admin()) {
        sp_log(SP_LOG_ERR, "autostart: run this from an elevated prompt");
        return 0;
    }
    if (remove) {
        _snprintf_s(cmd, sizeof cmd, _TRUNCATE,
                    "schtasks.exe /Delete /TN \"%s\" /F", SP_TASK_NAME);
        if (run_wait(cmd, 30000) != 0) {
            sp_log(SP_LOG_WARN, "autostart: task not present or delete failed");
            return 0;
        }
        sp_log(SP_LOG_OK, "autostart: logon task removed");
        return 1;
    }

    if (!exe_path || !exe_path[0]) {
        sp_log(SP_LOG_ERR, "autostart: executable path is unknown");
        return 0;
    }
    _snprintf_s(cmd, sizeof cmd, _TRUNCATE,
                "schtasks.exe /Create /TN \"%s\" /SC ONLOGON /RL HIGHEST /F "
                "/TR \"\\\"%s\\\" cycle --quiet\"",
                SP_TASK_NAME, exe_path);
    if (run_wait(cmd, 30000) != 0) {
        sp_log(SP_LOG_ERR,
               "autostart: schtasks could not create the task; create an "
               "elevated 'RRSpoof.exe cycle' entry by hand");
        return 0;
    }
    sp_log(SP_LOG_OK,
           "autostart: logon task created - '%s' cycle runs elevated at every "
           "logon, before the game", exe_path);
    return 1;
}
