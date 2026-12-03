/* spoof_cli.c - scriptable command line. */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void usage(void) {
    printf(
"RRSpoof " SPOOF_VERSION " - hardware identity spoofer\n"
"\n"
"usage: RRSpoof.exe <action> [options]\n"
"\n"
"actions:\n"
"  scan        read and show the current identity\n"
"  apply       replace the selected vectors\n"
"  verify      compare the live machine against the journal (exit 1 if any\n"
"              selected vector is missing or drifted)\n"
"  preflight   verify plus driver/admin state; use before launching the game\n"
"  cycle       restore --force then apply then preflight (post-reboot pass)\n"
"  repair      rebuild the display name from the adapter's real string; for a\n"
"              journal whose \"original\" is itself a spoof\n"
"  restore     put every journaled value back\n"
"  disable     alias for restore\n"
"  status      driver and journal state\n"
"  stat        live kernel-hook counters (disk path diagnostics)\n"
"  dump        hex dump of the last disk query reply the hook saw\n"
"  install-autostart   run 'cycle' elevated at every logon\n"
"  remove-autostart    delete that logon task\n"
"  selftest    offline parser and journal tests\n"
"\n"
"vectors (on by default; machine SID and gpu are opt-in):\n"
"  --no-disk           skip disk serial/model/revision\n"
"  --no-firmware       skip the physical SMBIOS table and mssmbios cache\n"
"  --no-bios-registry  skip HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS\n"
"  --no-nic            skip the network adapter MAC\n"
"  --gpu               enable the GPU identity strings (off: the name cannot\n"
"                      agree with the real PCI device id EAC reads)\n"
"  --no-gpu            skip the GPU identity (default)\n"
"  --no-monitor        skip monitor EDID\n"
"  --no-winid          skip MachineGuid/ProductId/SQM/install date\n"
"  --no-volume         skip the NTFS volume serial (default: system volume;\n"
"                      visible to the mounted volume after the next boot)\n"
"  --no-tpm            skip the TPM firmware version and endorsement key\n"
"  --tpm-quote-key     also invalidate EAC's TPM platform quote key\n"
"  --winid             only the Windows identity vector\n"
"  --machine-sid       request machine SID rotation (not applied by this build)\n"
"  --volume D:         select one volume for the volume vector\n"
"\n"
"options:\n"
"  --dry-run           show what would change, write nothing\n"
"  --force             restore even when the live value drifted\n"
"  --verbose           per-value debug output\n"
"  --quiet             only warnings, errors and the final verdict\n"
"  --no-driver         never load the kernel driver\n"
"  --driver            load the kernel driver before applying\n"
"  --gui               open the GUI\n"
"  -h, --help          this text\n");
}

static int wants_help(int argc, char** argv) {
    int i;
    for (i = 1; i < argc; ++i)
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) return 1;
    return 0;
}

int sp_cli_main(int argc, char** argv) {
    SP_CTX c;
    const char* action = NULL;
    int i, no_driver = 0;

    if (wants_help(argc, argv)) { usage(); return 0; }
    sp_engine_defaults(&c);
    for (i = 1; i < argc; ++i) {
        const char* a = argv[i];
        if (!strcmp(a, "--no-disk")) c.vectors &= ~VEC_DISK;
        else if (!strcmp(a, "--no-firmware")) c.vectors &= ~VEC_FIRMWARE;
        else if (!strcmp(a, "--no-bios-registry")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-biosreg")) c.vectors &= ~VEC_BIOSREG;
        else if (!strcmp(a, "--no-nic")) c.vectors &= ~VEC_NIC;
        else if (!strcmp(a, "--no-gpu")) c.vectors &= ~VEC_GPU;
        else if (!strcmp(a, "--gpu")) c.vectors |= VEC_GPU;
        else if (!strcmp(a, "--no-monitor")) c.vectors &= ~VEC_MONITOR;
        else if (!strcmp(a, "--no-winid")) c.vectors &= ~VEC_WINID;
        else if (!strcmp(a, "--no-volume")) c.vectors &= ~VEC_VOLUME;
        else if (!strcmp(a, "--no-tpm")) c.vectors &= ~VEC_TPM;
        else if (!strcmp(a, "--tpm-quote-key")) c.tpm_quote_key = 1;
        else if (!strcmp(a, "--winid")) c.vectors = VEC_WINID;
        else if (!strcmp(a, "--machine-sid")) { c.machine_sid = 1; c.vectors |= VEC_MACHINE_SID; }
        else if (!strcmp(a, "--volume")) {
            if (i + 1 < argc) {
                strncpy_s(c.volume, sizeof c.volume, argv[++i], _TRUNCATE);
                c.vectors |= VEC_VOLUME;
            }
        }
        else if (!strcmp(a, "--dry-run")) c.dry_run = 1;
        else if (!strcmp(a, "--force")) c.force = 1;
        else if (!strcmp(a, "--verbose") || !strcmp(a, "-v")) c.verbose = 2;
        else if (!strcmp(a, "--quiet") || !strcmp(a, "-q")) sp_log_quiet(1);
        else if (!strcmp(a, "--no-driver")) no_driver = 1;
        else if (!strcmp(a, "--driver")) c.force_driver = 1;
        else if (!strcmp(a, "--gui")) return sp_gui_run();
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(); return 0; }
        else if (a[0] != '-') {
            if (!action) action = a;
        } else {
            fprintf(stderr, "unknown option: %s\n", a);
            return 2;
        }
    }
    if (!action) { usage(); return 2; }
    if (no_driver) {
        c.no_driver = 1;
        if (c.force_driver) {
            sp_log(SP_LOG_WARN, "--no-driver overrides --driver");
            c.force_driver = 0;
        }
        if (c.vectors & (VEC_DISK | VEC_FIRMWARE | VEC_TPM)) {
            c.vectors &= ~(VEC_DISK | VEC_FIRMWARE | VEC_TPM);
            sp_log(SP_LOG_WARN,
                   "--no-driver drops the disk, firmware and tpm vectors");
        }
    }

    if (!strcmp(action, "selftest")) return sp_engine_selftest() ? 0 : 1;
    if (!strcmp(action, "status")) {
        SP_REP rep;
        sp_log(SP_LOG_INFO, "admin: %s", sp_is_admin() ? "yes" : "no");
        if (!sp_chan_probe(800, &rep))
            sp_log(SP_LOG_INFO, "driver: not running");
        else if (rep.status < 0)
            sp_log(SP_LOG_WARN,
                   "driver: answers, caller refused (0x%08X) - run elevated",
                   (unsigned)rep.status);
        else if (rep.reserved != SP_PROTO)
            sp_log(SP_LOG_WARN,
                   "driver: older image mapped (protocol 0x%08X, this build "
                   "0x%08X) - reboot to load the new one",
                   rep.reserved, SP_PROTO);
        else
            sp_log(SP_LOG_OK, "driver: answers (protocol 0x%08X, generation %llu)",
                   rep.reserved, (unsigned long long)rep.hits);
        sp_log(SP_LOG_INFO, "journals: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d monitor=%d winid=%d volume=%d tpm=%d",
               sp_journal_exists(JV_DISK), sp_journal_exists(JV_SMBIOS),
               sp_journal_exists(JV_BIOSREG), sp_journal_exists(JV_NIC),
               sp_journal_exists(JV_GPU), sp_journal_exists(JV_MONITOR),
               sp_journal_exists(JV_WINID), sp_journal_exists(JV_VOLUME),
               sp_journal_exists(JV_TPM));
        return 0;
    }
    if (!strcmp(action, "stat")) {
        SP_REP rep;
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_stat(&rep, 2000)) {
            sp_log(SP_LOG_ERR, "stat: driver not responding");
            return 1;
        }
        if (rep.status < 0) {
            sp_log(SP_LOG_ERR,
                   "stat: driver refused the query (0x%08X) - run elevated",
                   (unsigned)rep.status);
            return 1;
        }
        sp_log(SP_LOG_INFO,
               "disk hook: armed=%u calls=%llu queries=%llu ok=%llu pending=%llu "
               "err=%llu done=%llu patches=%llu",
               (unsigned)(rep.reserved & 0xFFu),
               (unsigned long long)rep.length,
               (unsigned long long)rep.physical,
               (unsigned long long)(rep.hits & 0xFFFFFFFFu),
               (unsigned long long)(rep.hits >> 32),
               (unsigned long long)(rep.reserved >> 8),
               (unsigned long long)rep.done,
               (unsigned long long)rep.blocks);
        return 0;
    }
    if (!strcmp(action, "dump")) {
        SP_REP rep;
        unsigned char d[300];
        unsigned n, i, cnt;
        memset(&rep, 0, sizeof rep);
        if (!sp_chan_stat(&rep, 2000)) {
            sp_log(SP_LOG_ERR, "dump: driver not responding");
            return 1;
        }
        if (rep.status < 0) {
            sp_log(SP_LOG_ERR,
                   "dump: driver refused the query (0x%08X) - run elevated",
                   (unsigned)rep.status);
            return 1;
        }
        n = sp_chan_dump(d, sizeof d);
        if (n < 64 || *(unsigned*)(d + 0) != 0x504D4444u) {
            sp_log(SP_LOG_WARN, "dump: no query captured yet (n=%u)", n);
            return 0;
        }
        printf("status=0x%08X hint=%u info=%u prop=%u sysbuf=0x%X userbuf=0x%X\n",
               *(unsigned*)(d + 4), *(unsigned*)(d + 8), *(unsigned*)(d + 12),
               *(unsigned*)(d + 16), *(unsigned*)(d + 20), *(unsigned*)(d + 24));
        printf("size=%u vendor=%u product=%u rev=%u serial=%u rules=%u n=%u armed=%u pending=%u\n",
               *(unsigned*)(d + 28), *(unsigned*)(d + 32), *(unsigned*)(d + 36),
               *(unsigned*)(d + 40), *(unsigned*)(d + 44), *(unsigned*)(d + 48),
               *(unsigned*)(d + 52), *(unsigned*)(d + 56), *(unsigned*)(d + 60));
        cnt = *(unsigned*)(d + 52);
        if (cnt > n - 64) cnt = n - 64;
        for (i = 0; i < cnt; i += 16) {
            unsigned j;
            printf("%04X  ", i);
            for (j = 0; j < 16; ++j) {
                if (i + j < cnt) printf("%02X ", d[64 + i + j]);
                else printf("   ");
            }
            printf(" ");
            for (j = 0; j < 16 && i + j < cnt; ++j) {
                unsigned char ch = d[64 + i + j];
                printf("%c", ch >= 32 && ch < 127 ? ch : '.');
            }
            printf("\n");
        }
        return 0;
    }
    if (!strcmp(action, "scan")) return sp_engine_scan(&c) ? 0 : 1;
    if (!strcmp(action, "verify")) return sp_engine_verify(&c) ? 0 : 1;
    if (!strcmp(action, "preflight")) return sp_engine_preflight(&c) ? 0 : 1;
    if (!strcmp(action, "repair")) return sp_engine_repair(&c) ? 0 : 1;
    if (!strcmp(action, "cycle")) return sp_engine_cycle(&c) ? 0 : 1;
    if (!strcmp(action, "install-autostart") || !strcmp(action, "remove-autostart")) {
        char exe[MAX_PATH] = "";
        GetModuleFileNameA(NULL, exe, sizeof exe);
        return sp_autostart_set(!strcmp(action, "remove-autostart"), exe) ? 0 : 1;
    }
    if (!strcmp(action, "restore") || !strcmp(action, "disable"))
        return sp_engine_restore(&c) ? 0 : 1;
    if (!strcmp(action, "apply"))
        return sp_engine_apply(&c) ? 0 : 1;
    fprintf(stderr, "unknown action: %s\n", action);
    usage();
    return 2;
}
