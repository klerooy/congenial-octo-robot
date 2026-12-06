/* spoof_gui.c - Win32 front end.  The controls only select a vector mask and
 * an action; the work is done by the same engine the CLI uses, on a worker
 * thread so the window stays responsive through device restarts. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define ID_DISK      1001
#define ID_FIRMWARE  1002
#define ID_BIOSREG   1003
#define ID_NIC       1004
#define ID_GPU       1005
#define ID_MONITOR   1006
#define ID_WINID     1007
#define ID_VOLUME    1008
#define ID_MSID      1009
#define ID_COMBO     1010
#define ID_TPM       1011
#define ID_TPMQK     1012
#define ID_DRYRUN    1013
#define ID_NODRIVER  1014
#define ID_EXTRA     1015
#define ID_TRACES    1016
#define ID_HOSTNAME  1017
#define ID_GAMEIDS   1018
#define ID_SCAN      1020
#define ID_APPLY     1021
#define ID_VERIFY    1022
#define ID_RESTORE   1023
#define ID_SELFTEST  1024
#define ID_CYCLE     1025
#define ID_PREFLIGHT 1026
#define WM_APP_LOG   (WM_APP + 1)
#define WM_APP_DONE  (WM_APP + 2)

typedef struct {
    int op;                       /* 1 scan, 2 apply, 3 verify, 4 restore,
                                     5 selftest, 6 cycle, 7 preflight */
    unsigned vectors;
    int machine_sid;
    int tpm_quote_key;
    int dry_run;
    int kernel;
    char volume[8];
} GUI_JOB;

static HWND g_win, g_log, g_status, g_combo;
static HWND g_buttons[7];
static volatile long g_busy;
static sp_log_fn g_prev_log;
static void* g_prev_ctx;

static void append_log(int level, const char* text) {
    char line[2400];
    const char* tag = level == SP_LOG_ERR ? "[ERR ] " :
                      level == SP_LOG_WARN ? "[WARN] " :
                      level == SP_LOG_OK ? "[ OK ] " :
                      level == SP_LOG_DEBUG ? "[DBG ] " : "[    ] ";
    int len = (int)GetWindowTextLengthA(g_log);
    _snprintf_s(line, sizeof line, _TRUNCATE, "%s%s\r\n", tag, text);
    SendMessageA(g_log, EM_SETSEL, len, len);
    SendMessageA(g_log, EM_REPLACESEL, FALSE, (LPARAM)line);
}

static void gui_log(void* ctx, int level, const char* text) {
    char* copy;
    (void)ctx;
    copy = _strdup(text);
    if (!copy) return;
    PostMessageA(g_win, WM_APP_LOG, (WPARAM)level, (LPARAM)copy);
}

static void set_busy(int busy) {
    int i;
    g_busy = busy;
    for (i = 0; i < (int)(sizeof g_buttons / sizeof g_buttons[0]); ++i)
        EnableWindow(g_buttons[i], !busy);
    SetWindowTextA(g_status, busy ? "working..." : "ready");
}

static unsigned selected_vectors(void) {
    unsigned v = 0;
    if (SendMessageA(GetDlgItem(g_win, ID_DISK), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_DISK;
    if (SendMessageA(GetDlgItem(g_win, ID_FIRMWARE), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_FIRMWARE;
    if (SendMessageA(GetDlgItem(g_win, ID_BIOSREG), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_BIOSREG;
    if (SendMessageA(GetDlgItem(g_win, ID_NIC), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_NIC;
    if (SendMessageA(GetDlgItem(g_win, ID_GPU), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_GPU;
    if (SendMessageA(GetDlgItem(g_win, ID_MONITOR), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_MONITOR;
    if (SendMessageA(GetDlgItem(g_win, ID_WINID), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_WINID;
    if (SendMessageA(GetDlgItem(g_win, ID_VOLUME), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_VOLUME;
    if (SendMessageA(GetDlgItem(g_win, ID_TPM), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_TPM;
    if (SendMessageA(GetDlgItem(g_win, ID_EXTRA), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_EXTRA;
    if (SendMessageA(GetDlgItem(g_win, ID_TRACES), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_TRACES;
    if (SendMessageA(GetDlgItem(g_win, ID_GAMEIDS), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_GAMEIDS;
    if (SendMessageA(GetDlgItem(g_win, ID_HOSTNAME), BM_GETCHECK, 0, 0) == BST_CHECKED) v |= VEC_HOSTNAME;
    return v;
}

static DWORD WINAPI worker(LPVOID param) {
    GUI_JOB* job = (GUI_JOB*)param;
    SP_CTX c;
    int result = 1;
    sp_engine_defaults(&c);
    c.vectors = job->vectors;
    c.machine_sid = job->machine_sid;
    c.tpm_quote_key = job->tpm_quote_key;
    c.verbose = 1;
    c.dry_run = job->dry_run;
    c.kernel = job->kernel;
    c.no_driver = job->kernel ? 0 : 1;
    if (job->volume[0]) strcpy_s(c.volume, sizeof c.volume, job->volume);
    if (job->op == 1) result = sp_engine_scan(&c);
    else if (job->op == 2) result = sp_engine_apply(&c);
    else if (job->op == 3) result = sp_engine_verify(&c);
    else if (job->op == 4) result = sp_engine_restore(&c);
    else if (job->op == 5) result = sp_engine_selftest();
    else if (job->op == 6) result = sp_engine_cycle(&c);
    else if (job->op == 7) result = sp_engine_preflight(&c);
    free(job);
    PostMessageA(g_win, WM_APP_DONE, result ? 1 : 0, 0);
    return 0;
}

static void start_job(int op) {
    GUI_JOB* job;
    HANDLE th;
    if (g_busy) return;
    job = (GUI_JOB*)calloc(1, sizeof *job);
    if (!job) return;
    job->op = op;
    job->vectors = selected_vectors();
    job->machine_sid = SendMessageA(GetDlgItem(g_win, ID_MSID), BM_GETCHECK, 0, 0) == BST_CHECKED;
    job->tpm_quote_key = SendMessageA(GetDlgItem(g_win, ID_TPMQK), BM_GETCHECK, 0, 0) == BST_CHECKED;
    job->dry_run = SendMessageA(GetDlgItem(g_win, ID_DRYRUN), BM_GETCHECK, 0, 0) == BST_CHECKED;
    job->kernel = SendMessageA(GetDlgItem(g_win, ID_NODRIVER), BM_GETCHECK, 0, 0) == BST_CHECKED;
    {
        int sel = (int)SendMessageA(g_combo, CB_GETCURSEL, 0, 0);
        if (sel > 0) {
            char txt[16];
            SendMessageA(g_combo, CB_GETLBTEXT, sel, (LPARAM)txt);
            if (txt[0]) job->volume[0] = txt[0];
        }
    }
    set_busy(1);
    th = CreateThread(NULL, 0, worker, job, 0, NULL);
    if (th) CloseHandle(th);
    else { free(job); set_busy(0); }
}

static void populate_drives(void) {
    DWORD mask = GetLogicalDrives();
    char d;
    SendMessageA(g_combo, CB_RESETCONTENT, 0, 0);
    SendMessageA(g_combo, CB_ADDSTRING, 0, (LPARAM)"(all fixed volumes)");
    SendMessageA(g_combo, CB_SETCURSEL, 0, 0);
    for (d = 'A'; d <= 'Z'; ++d) {
        char root[4] = { d, ':', '\\', 0 };
        char item[8];
        if (!(mask & (1u << (d - 'A')))) continue;
        if (GetDriveTypeA(root) == DRIVE_FIXED) {
            _snprintf_s(item, sizeof item, _TRUNCATE, "%c:", d);
            SendMessageA(g_combo, CB_ADDSTRING, 0, (LPARAM)item);
        }
    }
}

static HWND mk(const char* cls, const char* text, DWORD style, int x, int y,
               int w, int h, int id) {
    return CreateWindowExA(0, cls, text, WS_CHILD | WS_VISIBLE | style,
                           x, y, w, h, g_win, (HMENU)(INT_PTR)id, NULL, NULL);
}

static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        int x = 16, y = 14, i;
        static const struct { const char* text; int id; } boxes[] = {
            { "Disk model strings (PnP cache; IOCTL serial needs a driver)", ID_DISK },
            { "Firmware (mssmbios registry cache)", ID_FIRMWARE },
            { "BIOS registry mirror", ID_BIOSREG },
            { "Network adapter MAC", ID_NIC },
            { "GPU identity", ID_GPU },
            { "Monitor EDID", ID_MONITOR },
            { "Windows identity", ID_WINID },
            { "Volume serial", ID_VOLUME },
            { "TPM firmware + endorsement key", ID_TPM },
            { "Extra fingerprints (HwProfileGuid/BuildGUID/SusClientId)", ID_EXTRA },
            { "Game traces (analytics, crash, device-id files)", ID_TRACES },
            { "Game IDs (Sentry/Unity/EOS/Kefir caches)", ID_GAMEIDS },
            { "Hostname rotation", ID_HOSTNAME },
            { "TPM quote key (EAC re-key, advanced)", ID_TPMQK },
            { "Machine SID (advanced, not applied)", ID_MSID },
            { "Dry run (show changes, write nothing)", ID_DRYRUN },
            { "Kernel driver (load spoof_drv.sys; default)", ID_NODRIVER }        };
        SetWindowTextA(h, "RRSpoof " SPOOF_VERSION);
        for (i = 0; i < (int)(sizeof boxes / sizeof boxes[0]); ++i) {
            HWND cb = mk("BUTTON", boxes[i].text, BS_AUTOCHECKBOX, x, y, 440, 22,
                         boxes[i].id);
            SendMessageA(cb, BM_SETCHECK,
                         (boxes[i].id == ID_MSID || boxes[i].id == ID_TPMQK)
                             ? BST_UNCHECKED : BST_CHECKED, 0);
            y += 26;
        }
        mk("STATIC", "Volume:", WS_VISIBLE, x, y + 6, 60, 20, -1);
        g_combo = mk("COMBOBOX", "", CBS_DROPDOWNLIST | WS_VSCROLL, x + 64, y,
                     150, 200, ID_COMBO);
        populate_drives();
        y += 40;
        g_buttons[0] = mk("BUTTON", "Scan", BS_PUSHBUTTON, x, y, 74, 28, ID_SCAN);
        g_buttons[1] = mk("BUTTON", "Apply", BS_PUSHBUTTON, x + 80, y, 74, 28, ID_APPLY);
        g_buttons[2] = mk("BUTTON", "Verify", BS_PUSHBUTTON, x + 160, y, 74, 28, ID_VERIFY);
        g_buttons[3] = mk("BUTTON", "Restore", BS_PUSHBUTTON, x + 240, y, 74, 28, ID_RESTORE);
        g_buttons[4] = mk("BUTTON", "Cycle", BS_PUSHBUTTON, x + 320, y, 74, 28, ID_CYCLE);
        g_buttons[5] = mk("BUTTON", "Preflight", BS_PUSHBUTTON, x + 400, y, 74, 28, ID_PREFLIGHT);
        g_buttons[6] = mk("BUTTON", "Selftest", BS_PUSHBUTTON, x + 480, y, 74, 28, ID_SELFTEST);
        g_status = mk("STATIC", "ready", WS_VISIBLE, x, y + 36, 300, 20, -1);
        g_log = mk("EDIT", "", WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                   16, y + 62, 660, 220, -1);
        return 0;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_SCAN: start_job(1); return 0;
        case ID_APPLY: start_job(2); return 0;
        case ID_VERIFY: start_job(3); return 0;
        case ID_RESTORE: start_job(4); return 0;
        case ID_SELFTEST: start_job(5); return 0;
        case ID_CYCLE: start_job(6); return 0;
        case ID_PREFLIGHT: start_job(7); return 0;
        }
        break;
    case WM_APP_LOG: {
        char* text = (char*)lp;
        append_log((int)wp, text);
        free(text);
        return 0;
    }
    case WM_APP_DONE:
        set_busy(0);
        SetWindowTextA(g_status, wp ? "done" : "done with errors");
        return 0;
    case WM_CLOSE:
        if (g_busy) {
            MessageBoxA(h, "A job is still running. Wait for it to finish.",
                        "RRSpoof", MB_ICONINFORMATION | MB_OK);
            return 0;
        }
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        sp_set_log(g_prev_log, g_prev_ctx);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(h, msg, wp, lp);
}

int sp_gui_run(void) {
    WNDCLASSA wc;
    MSG msg;
    RECT r = { 0, 0, 692, 800 };

    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "RRSpoofWindow";
    if (!RegisterClassA(&wc)) return 1;
    AdjustWindowRect(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
    g_win = CreateWindowA(wc.lpszClassName, "RRSpoof " SPOOF_VERSION,
                          WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                          CW_USEDEFAULT, CW_USEDEFAULT,
                          r.right - r.left, r.bottom - r.top,
                          NULL, NULL, wc.hInstance, NULL);
    if (!g_win) return 1;
    g_prev_log = NULL;
    g_prev_ctx = NULL;
    sp_set_log(gui_log, g_win);
    ShowWindow(g_win, SW_SHOW);
    UpdateWindow(g_win);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    return (int)msg.wParam;
}
