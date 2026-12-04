/* spoof_driver.c - driverless build.
 *
 * No kernel driver is loaded, mapped, staged or referenced.  The three entry
 * points are kept so the rest of the engine can still call them, but every one
 * reports "not available" and does nothing.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

int sp_driver_ready(void) {
    return 0;
}

int sp_driver_load(const char* exe_dir, int verbose) {
    (void)exe_dir;
    (void)verbose;
    sp_log(SP_LOG_INFO, "driver: driverless build - no kernel driver");
    return 0;
}

void sp_driver_unload_hint(void) {
    /* Nothing was loaded. */
}
