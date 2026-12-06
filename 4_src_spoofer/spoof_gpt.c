/* spoof_gpt.c - GPT disk identity vector (DiskGUID in the GPT header).
 *
 * The GUID is the disk's identity in the partition table, not the volume
 * serial.  It lives at offset 0x38 of both the primary (LBA 1) and the backup
 * header.  The write is same-size and CRC-corrected, journaled and reversible.
 *
 * The system disk is always excluded: rewriting its header while Windows is
 * running risks the boot volume for no gain (EAC reads the system volume
 * through the mounted serial, which the volume vector already handles).
 *
 * Raw writes can be refused while a volume on the disk is mounted.  That is
 * reported per disk; the journal is removed after a clean rollback.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "spoof.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <winioctl.h>

#define GPT_SIG "EFI PART"
#define GPT_HDR_MIN 92u
#define GPT_GUID_OFF 0x38u
#define GPT_CRC_OFF 0x10u
#define GPT_MY_LBA 0x18u
#define GPT_ALT_LBA 0x20u
#define GPT_HDR_SIZE 0x0Cu
#define GPT_MAX_DISKS 16
#define GPT_MAX_REC 8

typedef struct {
    unsigned disk;
    unsigned sector_size;
    uint64_t primary_lba;
    uint64_t backup_lba;
    unsigned char old_guid[16];
    unsigned char new_guid[16];
} GPT_REC;

static uint32_t g32(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t g64(const unsigned char* p) {
    return (uint64_t)g32(p) | ((uint64_t)g32(p + 4) << 32);
}

static void p32(unsigned char* p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static uint32_t crc32(const unsigned char* p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    size_t i;
    unsigned k;
    for (i = 0; i < n; ++i) {
        c ^= p[i];
        for (k = 0; k < 8; ++k)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void guid_str(const unsigned char g[16], char out[40]) {
    sprintf_s(out, 40,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
              "%02x%02x%02x%02x%02x%02x",
              g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9],
              g[10], g[11], g[12], g[13], g[14], g[15]);
}

static int guid_zero(const unsigned char g[16]) {
    unsigned i;
    for (i = 0; i < 16; ++i)
        if (g[i]) return 0;
    return 1;
}

/* Stable per disk + original GUID.  Mixing the original means a second apply
 * after a lost journal does not derive the new GUID from the new one. */
static void make_guid(unsigned disk, const unsigned char oldg[16],
                      unsigned char out[16]) {
    unsigned char key[20];
    memset(key, 0, sizeof key);
    key[0] = (unsigned char)disk;
    memcpy(key + 4, oldg, 16);
    sp_id_reset_bytes(key, sizeof key);
    sp_id_bytes(out, 16);
    out[6] = (unsigned char)((out[6] & 0x0F) | 0x40);
    out[8] = (unsigned char)((out[8] & 0x3F) | 0x80);
    if (memcmp(out, oldg, 16) == 0) out[15] ^= 0xFF;
}

static HANDLE open_disk_ex(unsigned disk, int write) {
    char path[64];
    _snprintf_s(path, sizeof path, _TRUNCATE, "\\\\.\\PhysicalDrive%u", disk);
    return CreateFileA(path, GENERIC_READ | (write ? GENERIC_WRITE : 0),
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                       0, NULL);
}

static HANDLE open_disk(unsigned disk) { return open_disk_ex(disk, 1); }

static int disk_sector_size(HANDLE h, unsigned* out) {
    DISK_GEOMETRY_EX geo;
    DWORD got = 0;
    if (!DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, NULL, 0, &geo,
                         sizeof geo, &got, NULL))
        return 0;
    if (geo.Geometry.BytesPerSector < 512 ||
        geo.Geometry.BytesPerSector > 4096)
        return 0;
    *out = geo.Geometry.BytesPerSector;
    return 1;
}

/* Returns 1 when the LBA holds a structurally valid GPT header. */
static int read_hdr(HANDLE h, unsigned secsz, uint64_t lba,
                    unsigned char* sec, unsigned char* hdr) {
    LARGE_INTEGER off;
    DWORD got = 0;
    uint32_t hsize, stored, calc;
    memset(sec, 0, secsz);
    off.QuadPart = (LONGLONG)(lba * secsz);
    if (!SetFilePointerEx(h, off, NULL, FILE_BEGIN)) return 0;
    if (!ReadFile(h, sec, secsz, &got, NULL) || got != secsz) return 0;
    if (memcmp(sec, GPT_SIG, 8) != 0) return 0;
    hsize = g32(sec + GPT_HDR_SIZE);
    if (hsize < GPT_HDR_MIN || hsize > secsz) return 0;
    stored = g32(sec + GPT_CRC_OFF);
    p32(sec + GPT_CRC_OFF, 0);
    calc = crc32(sec, hsize);
    p32(sec + GPT_CRC_OFF, stored);
    if (calc != stored) return 0;
    memcpy(hdr, sec, secsz);
    return 1;
}

static int write_guid(HANDLE h, unsigned secsz, uint64_t lba,
                      const unsigned char guid[16], const unsigned char* oldg,
                      int* already) {
    unsigned char* sec = (unsigned char*)malloc(secsz);
    unsigned char* hdr = (unsigned char*)malloc(secsz);
    uint32_t hsize;
    LARGE_INTEGER off;
    DWORD put = 0;
    int ok = 0;
    if (!sec || !hdr) goto out;
    if (!read_hdr(h, secsz, lba, sec, hdr)) goto out;
    if (g64(hdr + GPT_MY_LBA) != lba) goto out;
    if (already) *already = 0;
    if (memcmp(hdr + GPT_GUID_OFF, guid, 16) == 0) {
        if (already) *already = 1;
        ok = 1;
        goto out;
    }
    if (oldg && memcmp(hdr + GPT_GUID_OFF, oldg, 16) != 0) goto out;
    hsize = g32(hdr + GPT_HDR_SIZE);
    memcpy(hdr + GPT_GUID_OFF, guid, 16);
    p32(hdr + GPT_CRC_OFF, 0);
    p32(hdr + GPT_CRC_OFF, crc32(hdr, hsize));
    off.QuadPart = (LONGLONG)(lba * secsz);
    if (!SetFilePointerEx(h, off, NULL, FILE_BEGIN)) goto out;
    if (!WriteFile(h, hdr, secsz, &put, NULL) || put != secsz) goto out;
    FlushFileBuffers(h);
    ok = 1;
out:
    free(sec);
    free(hdr);
    return ok;
}

/* Resolve the physical disk that hosts the Windows directory.  Never assume
 * C: - the system volume can be mounted under any letter, and excluding the
 * wrong disk before a raw GPT write is not recoverable enough to guess. */
static int system_disk(unsigned* out) {
    char win[MAX_PATH];
    char root[8];
    STORAGE_DEVICE_NUMBER sdn;
    DWORD got = 0;
    HANDLE h;

    if (!GetWindowsDirectoryA(win, sizeof win)) return 0;
    if (win[0] && win[1] == ':' && (win[2] == '\\' || win[2] == '/')) {
        _snprintf_s(root, sizeof root, _TRUNCATE, "\\\\.\\%c:", win[0]);
    } else {
        /* UNC or unusual path: fall back to the classic system drive, but do
         * not invent a disk number if even that cannot be queried. */
        DWORD n = GetLogicalDriveStringsA(0, NULL);
        char* drives = n ? (char*)malloc(n + 1) : NULL;
        int found = 0;
        if (drives && GetLogicalDriveStringsA(n, drives)) {
            const char* p = drives;
            while (*p) {
                if (GetDriveTypeA(p) == DRIVE_FIXED) {
                    _snprintf_s(root, sizeof root, _TRUNCATE, "\\\\.\\%c:", p[0]);
                    found = 1;
                    break;
                }
                p += strlen(p) + 1;
            }
        }
        free(drives);
        if (!found) return 0;
    }
    h = CreateFileA(root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &sdn,
                         sizeof sdn, &got, NULL)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    *out = sdn.DeviceNumber;
    return 1;
}

static int write_rec(const GPT_REC* r, const unsigned char guid[16],
                     const unsigned char* oldg, SP_CTX* c) {
    HANDLE h = open_disk(r->disk);
    int ok, a1 = 0, a2 = 0;
    if (h == INVALID_HANDLE_VALUE) {
        sp_log(SP_LOG_ERR, "gpt: disk %u: cannot open for write (%lu)",
               r->disk, GetLastError());
        return 0;
    }
    ok = write_guid(h, r->sector_size, r->primary_lba, guid, oldg, &a1);
    if (ok)
        ok = write_guid(h, r->sector_size, r->backup_lba, guid, oldg, &a2);
    CloseHandle(h);
    if (c->verbose)
        sp_log(SP_LOG_INFO, "gpt: disk %u: primary=%s backup=%s", r->disk,
               a1 ? "already" : "written", a2 ? "already" : "written");
    return ok;
}

static int read_guid(unsigned disk, unsigned* secsz_out, uint64_t* backup_out,
                     unsigned char guid[16], int* has_gpt) {
    HANDLE h = open_disk_ex(disk, 0);
    unsigned char* sec;
    unsigned char* hdr;
    unsigned secsz = 0;
    unsigned char alt[16];
    int ok = 0;
    *has_gpt = 0;
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!disk_sector_size(h, &secsz)) goto out;
    sec = (unsigned char*)malloc(secsz);
    hdr = (unsigned char*)malloc(secsz);
    if (!sec || !hdr) {
        free(sec);
        free(hdr);
        goto out;
    }
    if (read_hdr(h, secsz, 1, sec, hdr)) {
        *has_gpt = 1;
        memcpy(guid, hdr + GPT_GUID_OFF, 16);
        if (secsz_out) *secsz_out = secsz;
        if (backup_out) *backup_out = g64(hdr + GPT_ALT_LBA);
        ok = 1;
    } else {
        /* A 4K-native disk still reports a 512-byte logical sector here; a
         * valid signature at LBA 1 with the sector size we read is enough. */
        memcpy(alt, sec, 8);
        if (memcmp(alt, GPT_SIG, 8) != 0) *has_gpt = 0;
    }
    free(sec);
    free(hdr);
out:
    CloseHandle(h);
    return ok;
}

int sp_gpt_apply(SP_CTX* c, int restore) {
    unsigned i;

    if (restore) {
        sp_journal* j = sp_journal_open(JV_GPT);
        unsigned kind, n = 0, failed = 0;
        char* tag;
        DWORD type, oldlen, newlen;
        unsigned char *oldv, *newv;
        int absent;
        if (!j) {
            sp_log(SP_LOG_WARN, "gpt: no journal to restore");
            return 0;
        }
        while (sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                              &newv, &newlen)) {
            GPT_REC r;
            if (kind != SP_JK_BLOB || newlen != sizeof r) continue;
            memcpy(&r, newv, sizeof r);
            if (write_rec(&r, r.old_guid, r.new_guid, c)) {
                ++n;
            } else {
                sp_log(SP_LOG_WARN, "gpt: disk %u: restore write failed",
                       r.disk);
                ++failed;
            }
        }
        sp_journal_close(j);
        if (failed) {
            sp_log(SP_LOG_ERR,
                   "gpt: %u disk(s) could not be restored; journal kept",
                   failed);
            return 0;
        }
        sp_journal_remove(JV_GPT);
        sp_log(SP_LOG_OK, "gpt: restored %u disk GUID(s)", n);
        return n > 0;
    }

    if (!sp_is_admin() && !c->dry_run) {
        sp_log(SP_LOG_ERR, "gpt: run this from an elevated prompt");
        return 0;
    }
    {
        GPT_REC rec[GPT_MAX_REC];
        unsigned count = 0, sys = 0, have_sys = system_disk(&sys);
        unsigned misses = 0;
        if (!have_sys) {
            /* The system disk cannot be excluded, so a raw write could hit the
             * boot volume.  Fail closed: a wrong GPT header is not recoverable
             * enough to guess, and the system volume is covered by the volume
             * vector anyway. */
            sp_log(SP_LOG_ERR,
                   "gpt: cannot resolve the system disk - refusing to write any "
                   "GPT header (run elevated)");
            return 0;
        }
        for (i = 0; i < GPT_MAX_DISKS && count < GPT_MAX_REC && misses < 4; ++i) {
            unsigned char guid[16];
            unsigned secsz = 0;
            uint64_t backup = 0;
            int has = 0;
            if (!read_guid(i, &secsz, &backup, guid, &has)) {
                ++misses;
                continue;
            }
            misses = 0;
            if (!has) continue;
            if (guid_zero(guid)) continue;
            if (have_sys && i == sys) {
                sp_log(SP_LOG_INFO,
                       "gpt: disk %u is the system disk - excluded", i);
                continue;
            }
            memset(&rec[count], 0, sizeof rec[count]);
            rec[count].disk = i;
            rec[count].sector_size = secsz;
            rec[count].primary_lba = 1;
            rec[count].backup_lba = backup;
            memcpy(rec[count].old_guid, guid, 16);
            make_guid(i, guid, rec[count].new_guid);
            ++count;
        }
        if (!count) {
            sp_log(SP_LOG_INFO, "gpt: no non-system GPT disk to change");
            return 1;
        }
        for (i = 0; i < count; ++i) {
            char a[40], b[40];
            guid_str(rec[i].old_guid, a);
            guid_str(rec[i].new_guid, b);
            sp_log(SP_LOG_INFO, "gpt: disk %u: %s -> %s", rec[i].disk, a, b);
        }
        if (c->dry_run) return 1;

        {
            sp_journal* j = sp_journal_begin(JV_GPT);
            char tag[32];
            if (!j) {
                sp_log(SP_LOG_ERR, "gpt: journal alloc failed");
                return 0;
            }
            for (i = 0; i < count; ++i) {
                _snprintf_s(tag, sizeof tag, _TRUNCATE, "gpt%u", rec[i].disk);
                if (!sp_journal_blob(j, tag, &rec[i], sizeof rec[i], &rec[i],
                                     sizeof rec[i])) {
                    sp_journal_abort(j);
                    sp_log(SP_LOG_ERR, "gpt: journal write failed");
                    return 0;
                }
            }
            if (!sp_journal_commit(j)) {
                sp_journal_abort(j);
                sp_log(SP_LOG_ERR, "gpt: journal commit failed");
                return 0;
            }
        }
        {
            unsigned written = 0, failed = 0;
            for (i = 0; i < count; ++i) {
                if (write_rec(&rec[i], rec[i].new_guid, rec[i].old_guid, c)) {
                    ++written;
                } else {
                    ++failed;
                }
            }
            if (failed) {
                /* Roll back the disks that did accept the new GUID, then drop
                 * the journal only when every rollback succeeded. */
                unsigned rb_bad = 0;
                for (i = 0; i < count; ++i) {
                    if (!write_rec(&rec[i], rec[i].old_guid, rec[i].new_guid, c))
                        ++rb_bad;
                }
                if (!rb_bad) {
                    sp_journal_remove(JV_GPT);
                    sp_log(SP_LOG_ERR,
                           "gpt: %u disk(s) refused the write; all GUIDs "
                           "rolled back", failed);
                } else {
                    sp_log(SP_LOG_ERR,
                           "gpt: %u write(s) failed and %u rollback(s) failed; "
                           "journal kept - run `restore`", failed, rb_bad);
                }
                return 0;
            }
            sp_log(SP_LOG_OK, "gpt: %u disk GUID(s) replaced", written);
        }
        return 1;
    }
}

int sp_gpt_verify(SP_CTX* c) {
    sp_journal* j = sp_journal_open(JV_GPT);
    unsigned kind, spoofed = 0, original = 0, changed = 0, unreadable = 0;
    char* tag;
    DWORD type, oldlen, newlen;
    unsigned char *oldv, *newv;
    int absent;
    (void)c;
    if (!j) {
        sp_log(SP_LOG_INFO, "gpt: no journal (not applied)");
        return 0;
    }
    while (sp_journal_next(j, &kind, &tag, &type, &oldv, &oldlen, &absent,
                          &newv, &newlen)) {
        GPT_REC r;
        unsigned char guid[16];
        unsigned secsz = 0;
        uint64_t backup = 0;
        int has = 0;
        if (kind != SP_JK_BLOB || newlen != sizeof r) continue;
        memcpy(&r, newv, sizeof r);
        if (!read_guid(r.disk, &secsz, &backup, guid, &has) || !has) {
            sp_log(SP_LOG_WARN,
                   "gpt: disk %u: GPT header unreadable (run elevated)",
                   r.disk);
            ++unreadable;
            continue;
        }
        if (memcmp(guid, r.new_guid, 16) == 0) ++spoofed;
        else if (memcmp(guid, r.old_guid, 16) == 0) ++original;
        else ++changed;
    }
    sp_journal_close(j);
    sp_log((spoofed && !original && !changed && !unreadable) ? SP_LOG_OK
                                                             : SP_LOG_WARN,
           "gpt: SPOOFED=%u ORIGINAL=%u CHANGED=%u UNREADABLE=%u", spoofed,
           original, changed, unreadable);
    return (int)(original + changed + unreadable);
}

int sp_gpt_residual_report(void) {
    unsigned i, shown = 0;
    for (i = 0; i < GPT_MAX_DISKS && shown < 4; ++i) {
        unsigned char guid[16];
        unsigned secsz = 0;
        uint64_t backup = 0;
        int has = 0;
        char s[40];
        (void)secsz;
        (void)backup;
        if (!read_guid(i, &secsz, &backup, guid, &has) || !has) continue;
        if (guid_zero(guid)) continue;
        guid_str(guid, s);
        sp_log(SP_LOG_INFO, "gpt: disk %u DiskGUID = %s", i, s);
        ++shown;
    }
    if (!shown) sp_log(SP_LOG_INFO, "gpt: no GPT disk GUID readable");
    return 1;
}

/* Offline checks for the pieces that do not need a disk: the CRC the header
 * rewrite depends on, GUID version/variant bits, and determinism for the same
 * disk + original. */
int sp_gpt_selftest(void) {
    unsigned char original[16], a[16], b[16];
    int fails = 0;
    unsigned i;

    if (crc32((const unsigned char*)"123456789", 9) != 0xCBF43926u) {
        sp_log(SP_LOG_ERR, "gpt selftest: crc32 vector FAIL");
        ++fails;
    }
    for (i = 0; i < sizeof original; ++i) original[i] = (unsigned char)(0x40 + i);
    make_guid(0, original, a);
    make_guid(0, original, b);
    if (memcmp(a, b, 16) != 0) {
        sp_log(SP_LOG_ERR, "gpt selftest: deterministic GUID FAIL");
        ++fails;
    }
    if ((a[6] & 0xF0) != 0x40 || (a[8] & 0xC0) != 0x80) {
        sp_log(SP_LOG_ERR, "gpt selftest: GUID version/variant FAIL");
        ++fails;
    }
    make_guid(1, original, b);
    if (memcmp(a, b, 16) == 0) {
        sp_log(SP_LOG_ERR, "gpt selftest: per-disk GUID collision FAIL");
        ++fails;
    }
    if (!fails) sp_log(SP_LOG_OK, "gpt selftest: crc and GUID derivation ok");
    return fails == 0;
}
