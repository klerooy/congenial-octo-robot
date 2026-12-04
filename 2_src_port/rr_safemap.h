/* rr_safemap.h - In-process module mapping without the Windows loader.
 *
 * Maps a PE64 DLL into a live target with no LoadLibraryA and no
 * CreateRemoteThread: sections are written with WriteProcessMemory, imports
 * are bound against the target's own loader entries, TLS callbacks and the
 * exception directory are registered, and the entry point runs on a
 * short-lived thread created through ntdll. The image never enters the
 * target's PEB module list.
 *
 * This is the driverless injection path: run it against a process this
 * launcher just started, before Easy Anti-Cheat protects the process.
 */
#ifndef RR_SAFEMAP_H
#define RR_SAFEMAP_H

#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RR_SAFEMAP_RESULT {
    uint64_t base;      /* remote image base */
    uint32_t size;      /* SizeOfImage */
    DWORD    thread_id; /* thread used for entry-point dispatch */
} RR_SAFEMAP_RESULT;

/* Returns 1 on success, 0 on failure with a message in err. A success means
 * the image is mapped and its entry point returned without raising, not that
 * the mapped module finished initializing its own threads.
 */
int rr_safemap_dll(uint32_t pid, const char* dll_path, RR_SAFEMAP_RESULT* out,
               char* err, size_t err_cap);

/* Loader lookups through the target's PEB and LDR list. Both need only a
 * handle the kernel still answers reads for, so they work on a protected
 * process whose write rights are stripped. */
uint64_t rr_safemap_peb(HANDLE proc);
int rr_safemap_module(HANDLE proc, uint64_t peb, const char* name, uint64_t* base);

/* Map through a handle that was opened before the anti-cheat protected the
 * process. Pass NULL to go back to opening one per call. */
void rr_safemap_use_handle(HANDLE proc);

/* Thread handles taken in the same window. The APC is queued through these
 * first, because EAC strips THREAD_SET_CONTEXT from later OpenThread calls the
 * same way it strips PROCESS_VM_OPERATION from later OpenProcess calls. */
void rr_safemap_use_thread(HANDLE thread);

#ifdef __cplusplus
}
#endif

#endif /* RR_MAP_H */
