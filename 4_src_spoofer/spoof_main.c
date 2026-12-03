/* spoof_main.c - single entry point.
 *
 * No arguments (or --gui) opens the window; anything else is a CLI action.
 * The executable is a console image so actions can be scripted, and the
 * console is released before the window is created.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char** argv) {
    int gui = argc <= 1;
    int i;

    SetProcessDPIAware();
    for (i = 1; i < argc; ++i) {
        if (_stricmp(argv[i], "--gui") == 0) { gui = 1; break; }
        if (argv[i][0] != '-') break;
    }
    if (gui) {
        FreeConsole();
        return sp_gui_run();
    }
    return sp_cli_main(argc, argv);
}
