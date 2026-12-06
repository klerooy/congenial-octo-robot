/* spoof_volume.c - NTFS volume serial vector.
 *
 * The serial lives in the boot sector at 0x48 (8 bytes).  The volume is opened
 * normally, locked with FSCTL_LOCK_VOLUME (never dismounted by force), the
 * sector is read, the eight bytes are replaced, and the sector is written back.
 * The mounted VCB keeps the old value until the next mount, so verify reads the
 * raw sector and reports SPOOFED for the on-disk value.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <winioctl.h>

#ifndef FSCTL_LOCK_VOLUME
#define FSCTL_LOCK_VOLUME   CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 6, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef FSCTL_UNLOCK_VOLUME
#define FSCTL_UNLOCK_VOLUME CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 7, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

typedef struct {
    char drive;
    DWORD old_dword, new_dword;
    unsigned char old8[8], new8[8];
} VOL_REC;

static int open_volume(char drive, HANDLE* out, int write) {
    char path[16];
    DWORD access = GENERIC_READ | (write ? GENERIC_WRITE : 0);
    _snprintf_s(path, sizeof path, _TRUNCATE, "\\\\.\\%c:", drive);
    *out = CreateFileA(path, access,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                       OPEN_EXISTING, 0, NULL);
    return *out != INVALID_HANDLE_VALUE;
}

static int lock_volume(HANDLE h, DWORD code) {
    DWORD got = 0;
    return DeviceIoControl(h, code, NULL, 0, NULL, 0, &got, NULL) != 0;
}

static int read_sector(HANDLE h, unsigned char* sec) {
    DWORD got = 0;
    LARGE_INTEGER off;
    off.QuadPart = 0;
    if (!SetFilePointerEx(h, off, NULL, FILE_BEGIN)) return 0;
    return ReadFile(h, sec, 512, &got, NULL) && got == 512;
}

static int write_sector(HANDLE h, const unsigned char* sec) {
    DWORD put = 0;
    LARGE_INTEGER off;
    off.QuadPart = 0;
    if (!SetFilePointerEx(h, off, NULL, FILE_BEGIN)) return 0;
    if (!WriteFile(h, sec, 512, &put, NULL) || put != 512) return 0;
    FlushFileBuffers(h);
    return 1;
}

static int raw_serial(char drive, unsigned char out[8]) {
    HANDLE h;
    unsigned char sec[512];
    int ok = 0, locked;
    if (!open_volume(drive, &h, 0)) return 0;
    /* FSCTL_LOCK_VOLUME always fails on the system volume because the OS holds
     * open handles.  A serial read does not need the lock; the boot sector is
     * readable on an unlocked volume. */
    locked = lock_volume(h, FSCTL_LOCK_VOLUME);
    if (read_sector(h, sec) && memcmp(sec + 3, "NTFS    ", 8) == 0) {
        memcpy(out, sec + 0x48, 8);
        ok = 1;
    }
    if (locked) lock_volume(h, FSCTL_UNLOCK_VOLUME);
    CloseHandle(h);
    return ok;
}

static int set_raw_serial(char drive, const unsigned char in[8]) {
    HANDLE h;
    unsigned char sec[512];
    int ok = 0, locked;
    if (!open_volume(drive, &h, 1)) return 0;
    /* Same as above: try to lock, but a live system volume will refuse.  The
     * write is a full sector that was just read, with only the serial bytes
     * changed, so it is coherent either way. */
    locked = lock_volume(h, FSCTL_LOCK_VOLUME);
    if (read_sector(h, sec) && memcmp(sec + 3, "NTFS    ", 8) == 0) {
        memcpy(sec + 0x48, in, 8);
        ok = write_sector(h, sec);
    }
    if (locked) lock_volume(h, FSCTL_UNLOCK_VOLUME);
    CloseHandle(h);
    return ok;
}

static int collect(VOL_REC* rec, unsigned cap, int verbose, int dry) {
    DWORD mask = GetLogicalDrives();
    unsigned n = 0;
    char d;
    for (d = 'A'; d <= 'Z' && n < cap; ++d) {
        char root[4] = { d, ':', '\\', 0 };
        DWORD serial = 0;
        char fs[32] = "";
        if (!(mask & (1u << (d - 'A')))) continue;
        if (GetDriveTypeA(root) != DRIVE_FIXED) continue;
        if (!GetVolumeInformationA(root, NULL, 0, &serial, NULL, NULL, fs, sizeof fs))
            continue;
        if (_stricmp(fs, "NTFS") != 0) continue;
        memset(&rec[n], 0, sizeof rec[n]);
        rec[n].drive = d;
        rec[n].old_dword = serial;
        /* A dry run plans from the Win32 serial and must work unelevated; the
         * raw boot-sector read is only needed for a real write. */
        if (!dry && !raw_serial(d, rec[n].old8)) {
            if (verbose) sp_log(SP_LOG_WARN, "volume %c: raw sector unreadable", d);
            continue;
        }
        ++n;
    }
    return (int)n;
}

int sp_volume_apply(SP_CTX* c, int restore) {
    unsigned char want[8];
    char drive = (c->volume[0] && c->volume[0] != '-') ? c->volume[0] : 0;
    VOL_REC rec;
    sp_journal* j;

    if (restore) {
        sp_journal* j = sp_journal_open(JV_VOLUME);
        unsigned kind, n = 0, failed = 0, seen = 0;
        char* name;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;
        if (!j) { sp_log(SP_LOG_WARN, "volume: no journal to restore"); return 0; }
        while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen,
                              &absent, &newv, &newlen)) {
            VOL_REC rec;
            if (kind != SP_JK_BLOB || oldlen != sizeof rec) continue;
            ++seen;
            memcpy(&rec, oldv, sizeof rec);
            if (set_raw_serial(rec.drive, rec.old8)) ++n;
            else {
                sp_log(SP_LOG_WARN, "volume %c: restore write failed", rec.drive);
                ++failed;
            }
        }
        sp_journal_close(j);
        if (!seen) {
            sp_log(SP_LOG_WARN, "volume: journal has no volume record");
            return 0;
        }
        if (failed) {
            sp_log(SP_LOG_ERR,
                   "volume: %u restore write(s) failed; journal kept", failed);
            return 0;
        }
        sp_journal_remove(JV_VOLUME);
        sp_log(SP_LOG_OK, "volume: restored %u volume serial(s)", n);
        return n > 0;
    }

    if (drive) {
        unsigned char old8[8];
        DWORD serial = 0;
        char root[4] = { drive, ':', '\\', 0 };
        if (GetDriveTypeA(root) != DRIVE_FIXED ||
            !GetVolumeInformationA(root, NULL, 0, &serial, NULL, NULL, NULL, 0) ||
            (!c->dry_run && !raw_serial(drive, old8))) {
            sp_log(SP_LOG_ERR, "volume %c: not a readable fixed NTFS volume", drive);
            return 0;
        }
        memset(&rec, 0, sizeof rec);
        rec.drive = drive;
        rec.old_dword = serial;
        if (!c->dry_run) memcpy(rec.old8, old8, 8);
    } else {
        int n = collect(&rec, 1, c->verbose, c->dry_run);
        if (!n) {
            sp_log(SP_LOG_ERR, "volume: no NTFS fixed volumes");
            return 0;
        }
        drive = rec.drive;
    }

    /* Idempotency: if the boot sector already carries the serial recorded in
     * the live journal, the write happened (a repeated apply after the journal
     * guard was bypassed, or a retry after a partial cycle).  Rewriting would
     * derive a new fake from the fake and leave the mounted volume pending for
     * no gain.  Report the existing state and leave the journal alone. */
    if (!c->dry_run) {
        sp_journal* old = sp_journal_open(JV_VOLUME);
        if (old) {
            unsigned kind;
            char* name;
            DWORD type, oldlen, newlen;
            unsigned char *oldv, *newv;
            int absent;
            while (sp_journal_next(old, &kind, &name, &type, &oldv, &oldlen,
                                  &absent, &newv, &newlen)) {
                VOL_REC prev;
                if (kind != SP_JK_BLOB || newlen != sizeof prev) continue;
                memcpy(&prev, newv, sizeof prev);
                if (prev.drive != rec.drive) continue;
                if (memcmp(rec.old8, prev.new8, 8) == 0) {
                    sp_journal_close(old);
                    sp_log(SP_LOG_OK,
                           "volume %c: serial already %08lX on disk (journal "
                           "present); nothing to write",
                           rec.drive,
                           (unsigned long)(prev.new_dword));
                    return 1;
                }
                sp_journal_close(old);
                sp_log(SP_LOG_ERR,
                       "volume %c: a journal exists but the boot sector no "
                       "longer carries its replacement; run `restore` first",
                       rec.drive);
                return 0;
            }
            sp_journal_close(old);
        }
    }

    {
        /* Key on the raw boot-sector serial, not the mounted one.  After a
         * restore the mounted serial is still the previous replacement until
         * the next mount, so keying on it would hand out a new identity every
         * cycle; the on-disk original keeps the replacement stable. */
        unsigned char key[5];
        key[0] = (unsigned char)rec.drive;
        if (!c->dry_run)
            memcpy(key + 1, rec.old8, 4);
        else
            memcpy(key + 1, &rec.old_dword, 4);
        sp_id_reset_bytes(key, sizeof key);
    }
    sp_id_bytes(want, 8);
    want[0] |= 1;                       /* non-zero serial */
    rec.new_dword = (DWORD)want[0] | ((DWORD)want[1] << 8) |
                    ((DWORD)want[2] << 16) | ((DWORD)want[3] << 24);
    memcpy(rec.new8, want, 8);

    if (c->dry_run) {
        sp_log(SP_LOG_INFO, "volume %c: serial %08lX -> %08lX",
               rec.drive, (unsigned long)rec.old_dword,
               (unsigned long)rec.new_dword);
        return 1;
    }
    /* Journal first: the boot sector write must never be unrollbackable. */
    j = sp_journal_begin(JV_VOLUME);
    if (!j) {
        sp_log(SP_LOG_ERR, "volume: journal alloc failed");
        return 0;
    }
    if (!sp_journal_blob(j, "volume", &rec, sizeof rec, &rec, sizeof rec) ||
        !sp_journal_commit(j)) {
        sp_journal_abort(j);
        sp_log(SP_LOG_ERR, "volume: journal write failed; boot sector untouched");
        return 0;
    }
    if (!set_raw_serial(rec.drive, rec.new8)) {
        sp_journal_remove(JV_VOLUME);
        sp_log(SP_LOG_ERR, "volume %c: boot sector write failed (%lu)",
               rec.drive, GetLastError());
        return 0;
    }
    sp_log(SP_LOG_OK, "volume %c: serial %08lX -> %08lX (on-disk; active at next mount)",
           rec.drive, (unsigned long)rec.old_dword, (unsigned long)rec.new_dword);
    return 1;
}

int sp_volume_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_VOLUME);
    unsigned spoofed = 0, original = 0, changed = 0, unreadable = 0, pending = 0;
    unsigned seen = 0;
    unsigned kind;
    char* name;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;

    if (!j) { sp_log(SP_LOG_WARN, "volume: no journal to verify"); return 0; }
    while (sp_journal_next(j, &kind, &name, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        VOL_REC rec;
        unsigned char live[8];
        DWORD mounted = 0;
        char root[4] = { 0, ':', '\\', 0 };
        if (kind != SP_JK_BLOB || newlen != sizeof rec) continue;
        ++seen;
        memcpy(&rec, newv, sizeof rec);
        if (!raw_serial(rec.drive, live)) {
            sp_log(SP_LOG_WARN,
                   "volume %c: boot sector unreadable (run elevated)", rec.drive);
            ++unreadable;
            continue;
        }
        if (memcmp(live, rec.new8, 8) == 0) ++spoofed;
        else if (memcmp(live, rec.old8, 8) == 0) ++original;
        else ++changed;

        /* The boot sector is already spoofed, but the mounted volume keeps
         * the old serial until the next mount.  EAC reads the mounted value,
         * so a pending serial is not ready even when the raw bytes match. */
        root[0] = rec.drive;
        if (GetVolumeInformationA(root, NULL, 0, &mounted, NULL, NULL, NULL, 0) &&
            mounted != rec.new_dword) {
            sp_log(SP_LOG_WARN,
                   "volume %c: mounted serial %08lX != on-disk %08lX; reboot "
                   "required", rec.drive, (unsigned long)mounted,
                   (unsigned long)rec.new_dword);
            ++pending;
        }
    }
    sp_journal_close(j);
    if (!seen) {
        sp_log(SP_LOG_WARN, "volume: journal has no volume record");
        return 1;
    }
    sp_log((spoofed && !original && !changed && !unreadable && !pending)
               ? SP_LOG_OK
               : SP_LOG_WARN,
           "volume: SPOOFED=%u ORIGINAL=%u CHANGED=%u UNREADABLE=%u PENDING=%u",
           spoofed, original, changed, unreadable, pending);
    return (int)(original + changed + unreadable + pending);
}
