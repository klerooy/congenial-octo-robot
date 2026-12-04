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
"  status      admin and journal state\n"
"  stat        kernel-hook counters (always empty: driverless build)\n"
"  dump        last disk query reply (always empty: driverless build)\n"
"  install-autostart   run 'cycle' elevated at every logon\n"
"  remove-autostart    delete that logon task\n"
"  selftest    offline parser and journal tests\n"
"\n"
"vectors (on by default; machine SID and gpu are opt-in):\n"
"  --no-disk           skip the disk PnP model strings\n"
"  --no-firmware       skip the SMBIOS strings in the mssmbios registry cache\n"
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
"  --no-extra          skip HwProfileGuid/BuildGUID/SusClientId/InstallationID\n"
"  --no-traces         skip the game analytics/crash/device-id cleanup\n"
"  --no-hostname       skip the Windows computer name rotation\n"
"  --winid             only the Windows identity vector\n"
"  --machine-sid       request machine SID rotation (not applied by this build)\n"
"  --volume D:         select one volume for the volume vector\n"
"\n"
"options:\n"
"  --dry-run           show what would change, write nothing\n"
"  --force             restore even when the live value drifted\n"
"  --verbose           per-value debug output\n"
"  --quiet             only warnings, errors and the final verdict\n"
"  --no-driver         accepted for compatibility (build is always driverless)\n"
"  --driver            accepted for compatibility (ignored)\n"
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
    int i;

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
        else if (!strcmp(a, "--no-extra")) c.vectors &= ~VEC_EXTRA;
        else if (!strcmp(a, "--no-traces")) c.vectors &= ~VEC_TRACES;
        else if (!strcmp(a, "--no-hostname")) c.vectors &= ~VEC_HOSTNAME;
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
        else if (!strcmp(a, "--no-driver") || !strcmp(a, "--driver")) {
            /* Accepted for script compatibility.  This build never loads a
             * kernel driver, so neither flag changes the vector mask. */
            c.no_driver = 1;
        }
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

    if (!strcmp(action, "selftest")) return sp_engine_selftest() ? 0 : 1;
    if (!strcmp(action, "status")) {
        sp_log(SP_LOG_INFO, "admin: %s", sp_is_admin() ? "yes" : "no");
        sp_log(SP_LOG_INFO,
               "driver: driverless build (no kernel driver is loaded or needed)");
        sp_log(SP_LOG_INFO,
               "journals: disk=%d firmware=%d biosreg=%d nic=%d gpu=%d "
               "monitor=%d winid=%d volume=%d tpm=%d extra=%d hostname=%d",
               sp_journal_exists(JV_DISK), sp_journal_exists(JV_SMBIOS),
               sp_journal_exists(JV_BIOSREG), sp_journal_exists(JV_NIC),
               sp_journal_exists(JV_GPU), sp_journal_exists(JV_MONITOR),
               sp_journal_exists(JV_WINID), sp_journal_exists(JV_VOLUME),
               sp_journal_exists(JV_TPM), sp_journal_exists(JV_EXTRA),
               sp_journal_exists(JV_HOSTNAME));
        return 0;
    }
    if (!strcmp(action, "stat") || !strcmp(action, "dump")) {
        sp_log(SP_LOG_INFO,
               "%s: driverless build - no kernel hook exists, nothing to show",
               action);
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
